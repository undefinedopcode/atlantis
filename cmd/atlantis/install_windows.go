//go:build windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.org/x/term"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// On Windows, server install makes a Windows Service that runs "atlantis
// server run" as your account, from boot, signed in or not: it needs an
// administrator's terminal, and your password (Windows keeps it with the
// service; atlantis doesn't). With --user, a value in HKCU's Run key runs
// "atlantis server start" each time you sign in, without administrator
// rights; the server stops when you sign out. Only one of the two.

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const runApprovedKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
const runValue = "atlantis Server"

// serviceName: atlantis-<SID>, one per account, as Rex's RexServer-<SID>.
func serviceName() string {
	sid, err := identity.OwnSID()
	if err != nil {
		return "atlantis"
	}
	return "atlantis-" + sid
}

// serviceEnv: the environment that places the server's files, given to
// the service so that it finds what this command does.
var serviceEnv = []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "REX_CONFIG"}

func openService() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(serviceName())
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

// serviceExists: whether this account's service is there (seen without
// administrator rights).
func serviceExists() bool {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	name, _ := windows.UTF16PtrFromString(serviceName())
	s, err := windows.OpenService(h, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	windows.CloseServiceHandle(s)
	return true
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func installServer(in *installer, exe string, rec installRecord) (object, error) {
	if rec.User {
		return installSignIn(in, exe, rec)
	}
	return installService(in, exe, rec)
}

// installSignIn: the HKCU Run value.
func installSignIn(in *installer, exe string, rec installRecord) (object, error) {
	if serviceExists() {
		return nil, fmt.Errorf("the service %s runs your server already, and only one of the two can: remove it first with atlantis server uninstall, from a terminal started with Run as administrator", serviceName())
	}
	line := windows.ComposeCommandLine(append([]string{exe, "server", "start"}, rec.Flags...))
	err := in.do(fmt.Sprintf(`setting HKCU\%s\%s to %s`, runKey, runValue, line), func() error {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.SetStringValue(runValue, line)
	})
	if err != nil {
		return nil, err
	}
	if signInTurnedOff() {
		in.note("it's turned off in the Startup tab of Task Manager (or Settings, Apps, Startup), so Windows skips it: turn it on there")
	}
	result := object{"platform": "windows", "mode": "sign-in", "value": `HKCU\` + runKey + `\` + runValue, "started": false}
	free, err := in.takeOver("when you next sign in")
	if err != nil {
		return nil, err
	}
	if free {
		err := in.do("starting a server now: "+line, func() error {
			_, err := startDetached(rec.Flags, defaultStateDir(), 50<<20)
			return err
		})
		if err != nil {
			return nil, err
		}
		pid, err := in.started()
		if err != nil {
			return nil, err
		}
		result["started"], result["pid"] = !in.dryRun, pid
	}
	return result, nil
}

// signInTurnedOff: Task Manager's Startup tab keeps a value per entry; an
// odd first byte is "disabled".
func signInTurnedOff() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runApprovedKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	b, _, err := k.GetBinaryValue(runValue)
	return err == nil && len(b) > 0 && b[0]&1 == 1
}

func installService(in *installer, exe string, rec installRecord) (object, error) {
	if !elevated() {
		return nil, errors.New("installing the service needs administrator rights: run this from a terminal started with Run as administrator, or use --user to start the server when you sign in")
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	account := u.Username // PC\alice
	sid, err := identity.OwnSID()
	if err != nil {
		return nil, err
	}
	password := ""
	if !in.dryRun {
		if password, err = readPassword(in, account); err != nil {
			return nil, err
		}
		if err := checkPassword(account, password); err != nil {
			return nil, fmt.Errorf("that password doesn't sign in as %s: %w (it's your Windows password, or your Microsoft account's, not a PIN)", account, err)
		}
	}
	if err := in.do(fmt.Sprintf("granting %s the right to log on as a service", account), func() error {
		return grantServiceLogon(sid)
	}); err != nil {
		return nil, err
	}
	name := serviceName()
	display := "atlantis (" + account + ")"
	args := append([]string{"server", "run"}, rec.Flags...)
	cmdline := windows.ComposeCommandLine(append([]string{exe}, args...))
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err == nil {
		defer s.Close()
		err = in.do(fmt.Sprintf("updating the service %s (\"%s\"): %s", name, display, cmdline), func() error {
			cfg, err := s.Config()
			if err != nil {
				return err
			}
			cfg.BinaryPathName, cfg.DisplayName = cmdline, display
			cfg.StartType, cfg.DelayedAutoStart = mgr.StartAutomatic, true
			cfg.ServiceStartName, cfg.Password = account, password
			return s.UpdateConfig(cfg)
		})
	} else {
		err = in.do(fmt.Sprintf("creating the service %s (\"%s\"), Automatic (Delayed Start): %s", name, display, cmdline), func() error {
			var err error
			s, err = m.CreateService(name, exe, mgr.Config{
				DisplayName:      display,
				Description:      "atlantis, a Rex terminal server, for " + account + ": its sessions and the programs in them.",
				StartType:        mgr.StartAutomatic,
				DelayedAutoStart: true,
				ServiceStartName: account,
				Password:         password,
			}, args...)
			if err == nil {
				defer s.Close()
			}
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	if !in.dryRun {
		// Started again after a failure (not after atlantis server stop).
		s2, err := m.OpenService(name)
		if err == nil {
			s2.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
				{Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 24*3600)
			setServiceEnv(name)
			s2.Close()
		}
	}
	if err := removeSignIn(in); err != nil {
		return nil, err
	}
	result := object{"platform": "windows", "mode": "service", "service": name, "started": false}
	free, err := in.takeOver("at the next boot")
	if err != nil {
		return nil, err
	}
	if free {
		if err := in.do("starting the service "+name, func() error { return startService(name) }); err != nil {
			return nil, err
		}
		pid, err := in.started()
		if err != nil {
			return nil, err
		}
		result["started"], result["pid"] = !in.dryRun, pid
	}
	in.note("its log: atlantis server logs")
	return result, nil
}

func readPassword(in *installer, account string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprintf(in.c.err, "Windows password for %s (kept by Windows with the service, not by atlantis): ", account)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(in.c.err)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("the service needs your Windows password, on standard input when there's no terminal")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

var (
	advapi32                = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW          = advapi32.NewProc("LogonUserW")
	procLsaOpenPolicy       = advapi32.NewProc("LsaOpenPolicy")
	procLsaAddAccountRights = advapi32.NewProc("LsaAddAccountRights")
	procLsaClose            = advapi32.NewProc("LsaClose")
	procLsaNtStatusToWinErr = advapi32.NewProc("LsaNtStatusToWinError")
)

// checkPassword signs in as the account (a network logon: it only checks).
func checkPassword(account, password string) error {
	domain, name := ".", account
	if d, n, ok := strings.Cut(account, `\`); ok {
		domain, name = d, n
	}
	pn, _ := windows.UTF16PtrFromString(name)
	pd, _ := windows.UTF16PtrFromString(domain)
	pp, _ := windows.UTF16PtrFromString(password)
	const logonNetwork, providerDefault = 3, 0
	var h windows.Handle
	r, _, err := procLogonUserW.Call(uintptr(unsafe.Pointer(pn)), uintptr(unsafe.Pointer(pd)), uintptr(unsafe.Pointer(pp)),
		logonNetwork, providerDefault, uintptr(unsafe.Pointer(&h)))
	if r == 0 {
		return err
	}
	windows.CloseHandle(h)
	return nil
}

// grantServiceLogon gives the account SeServiceLogonRight, which Windows
// needs to start a service as it.
func grantServiceLogon(sidString string) error {
	sid, err := windows.StringToSid(sidString)
	if err != nil {
		return err
	}
	type lsaObjectAttributes struct {
		Length                   uint32
		RootDirectory            windows.Handle
		ObjectName               uintptr
		Attributes               uint32
		SecurityDescriptor       uintptr
		SecurityQualityOfService uintptr
	}
	const policyCreateAccount, policyLookupNames = 0x10, 0x800
	attrs := lsaObjectAttributes{Length: uint32(unsafe.Sizeof(lsaObjectAttributes{}))}
	var policy windows.Handle
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), policyCreateAccount|policyLookupNames,
		uintptr(unsafe.Pointer(&policy))); st != 0 {
		return lsaError("LsaOpenPolicy", st)
	}
	defer procLsaClose.Call(uintptr(policy))
	right, err := windows.NewNTUnicodeString("SeServiceLogonRight")
	if err != nil {
		return err
	}
	if st, _, _ := procLsaAddAccountRights.Call(uintptr(policy), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(right)), 1); st != 0 {
		return lsaError("LsaAddAccountRights", st)
	}
	return nil
}

func lsaError(what string, status uintptr) error {
	code, _, _ := procLsaNtStatusToWinErr.Call(status)
	return fmt.Errorf("%s: %w", what, windows.Errno(code))
}

// setServiceEnv gives the service the environment that places files
// (the service key's Environment value), or takes it away.
func setServiceEnv(name string) {
	var env []string
	for _, k := range serviceEnv {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if len(env) == 0 {
		k.DeleteValue("Environment")
		return
	}
	k.SetStringsValue("Environment", env)
}

func startService(name string) error {
	m, s, err := openService()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	// One stopping (the idle server, stopped for it) finishes first.
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped || st.State == svc.Running {
			break
		}
	}
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		return nil
	}
	return s.Start()
}

// removeSignIn deletes the HKCU Run value, if it's there.
func removeSignIn(in *installer) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if _, _, err := k.GetStringValue(runValue); err != nil {
		return nil
	}
	return in.do(fmt.Sprintf(`deleting HKCU\%s\%s`, runKey, runValue), func() error { return k.DeleteValue(runValue) })
}

func uninstallServer(in *installer) (object, error) {
	result := object{"platform": "windows", "removed": []string{}}
	removed := []string{}
	// The sign-in entry: a server it started keeps running.
	before := len(in.steps)
	if err := removeSignIn(in); err != nil {
		return nil, err
	}
	if len(in.steps) > before {
		removed = append(removed, "sign-in")
		in.note("a server it started keeps running, with its sessions: atlantis server stop stops it")
	}
	if serviceExists() {
		if !elevated() {
			return nil, errors.New("removing the service needs administrator rights: run this from a terminal started with Run as administrator")
		}
		name := serviceName()
		// Stopping it ends the programs in its sessions (they're saved,
		// and restored when a server next starts).
		err := in.do("stopping and deleting the service "+name, func() error {
			m, s, err := openService()
			if err != nil {
				return err
			}
			defer m.Disconnect()
			defer s.Close()
			if st, err := s.Query(); err == nil && st.State != svc.Stopped {
				s.Control(svc.Stop)
				for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
					if st, err := s.Query(); err != nil || st.State == svc.Stopped {
						break
					}
				}
			}
			return s.Delete()
		})
		if err != nil {
			return nil, err
		}
		removed = append(removed, "service")
		in.note("your account keeps the right to log on as a service (other services may need it)")
	}
	if len(removed) == 0 {
		in.note("not installed: no service %s, and no sign-in entry", serviceName())
	}
	result["removed"] = removed
	return result, nil
}
