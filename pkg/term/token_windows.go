//go:build windows

package term

import (
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Programs run without administrator rights, as after a normal sign-in,
// even when the server has them: a service run as an administrator's
// account (server install), or a server started from an elevated
// terminal or over ssh (Windows sshd gives administrators their full
// token). Their token is the server's with the administrator groups
// for deny only, a standard user's privileges, medium integrity, and
// the user as owner of what they make.
//
// The linked token UAC keeps (TokenLinkedToken) would be the same, but
// it's an identification token unless the caller has SeTcbPrivilege, so
// it can't start a program; and a service has none.

// standardPrivileges: what a standard user's token holds.
var standardPrivileges = []string{"SeChangeNotifyPrivilege", "SeShutdownPrivilege", "SeUndockPrivilege",
	"SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege"}

// adminGroups: made deny-only. Administrators, and "Local account and
// member of Administrators group".
var adminGroups = []string{"S-1-5-32-544", "S-1-5-114"}

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

const luaToken = 0x4 // CreateRestrictedToken's LUA_TOKEN

// programToken: the token programs start with, or 0 for the server's own
// (when it isn't elevated). Made once.
var programToken = sync.OnceValues(func() (windows.Token, error) {
	self := windows.GetCurrentProcessToken()
	if !self.IsElevated() {
		return 0, nil
	}
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &own); err != nil {
		return 0, fmt.Errorf("the server's token: %w", err)
	}
	defer own.Close()
	t, err := filteredToken(own)
	if err != nil {
		return 0, fmt.Errorf("a token without administrator rights for programs: %w", err)
	}
	return t, nil
})

func filteredToken(own windows.Token) (windows.Token, error) {
	var disable []windows.SIDAndAttributes
	for _, s := range adminGroups {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return 0, err
		}
		disable = append(disable, windows.SIDAndAttributes{Sid: sid})
	}
	// Every privilege but a standard user's goes.
	keep := map[windows.LUID]bool{}
	for _, name := range standardPrivileges {
		var l windows.LUID
		if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &l) == nil {
			keep[l] = true
		}
	}
	var n uint32
	windows.GetTokenInformation(own, windows.TokenPrivileges, nil, 0, &n)
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(own, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return 0, err
	}
	privs := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	var remove []windows.LUIDAndAttributes
	for _, p := range unsafe.Slice(&privs.Privileges[0], privs.PrivilegeCount) {
		if !keep[p.Luid] {
			remove = append(remove, windows.LUIDAndAttributes{Luid: p.Luid})
		}
	}
	var t windows.Token
	var removePtr *windows.LUIDAndAttributes
	if len(remove) > 0 {
		removePtr = &remove[0]
	}
	r, _, err := procCreateRestrictedToken.Call(uintptr(own), luaToken,
		uintptr(len(disable)), uintptr(unsafe.Pointer(&disable[0])),
		uintptr(len(remove)), uintptr(unsafe.Pointer(removePtr)),
		0, 0, uintptr(unsafe.Pointer(&t)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", err)
	}
	if err := adjustToken(t, own); err != nil {
		t.Close()
		return 0, err
	}
	return t, nil
}

// adjustToken: medium integrity; the user, not Administrators, as the
// owner of new objects, and a default DACL for the user and SYSTEM (an
// elevated token's grants Administrators, which is deny-only now, so a
// program couldn't open what it made).
func adjustToken(t, own windows.Token) error {
	medium, err := windows.StringToSid("S-1-16-8192")
	if err != nil {
		return err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(t, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)),
		label.Size()); err != nil {
		return fmt.Errorf("integrity level: %w", err)
	}
	u, err := own.GetTokenUser()
	if err != nil {
		return err
	}
	owner := struct{ Owner *windows.SID }{u.User.Sid}
	if err := windows.SetTokenInformation(t, windows.TokenOwner, (*byte)(unsafe.Pointer(&owner)),
		uint32(unsafe.Sizeof(owner))); err != nil {
		return fmt.Errorf("owner: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)", u.User.Sid))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	def := struct{ DefaultDacl *windows.ACL }{dacl}
	if err := windows.SetTokenInformation(t, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&def)),
		uint32(unsafe.Sizeof(def))); err != nil {
		return fmt.Errorf("default DACL: %w", err)
	}
	return nil
}
