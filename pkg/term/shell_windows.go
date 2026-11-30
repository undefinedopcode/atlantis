//go:build windows

package term

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

// psIntegration is shell integration for PowerShell (5.1 and 7), as
// Unix shells get it from their own configuration: run after the user's
// profile, it wraps whatever prompt that left so each prompt reports
//
//   - OSC 133;D;CODE, the last command's end and status (from the second
//     prompt on), then OSC 7, the location as a file:// URL (a FileSystem
//     location only), then OSC 133;A before the prompt's text and 133;B
//     after it;
//   - OSC 133;C when Enter runs the line, if PSReadLine is there and Enter
//     is still its own (a binding of the user's is left alone).
//
// The prompt's text is the user's own, unchanged. $? and $LASTEXITCODE
// are kept for it.
const psIntegration = `if ($null -eq $global:__atlantis) {
  $global:__atlantis = @{ Prompt = $function:prompt; Ran = $false }
  function global:prompt {
    $ok = $?
    $code = $global:LASTEXITCODE
    $e = [char]27
    $st = "$e\"
    $out = ''
    if ($global:__atlantis.Ran) {
      $c = if ($ok) { 0 } elseif ($code) { $code } else { 1 }
      $out += "$e]133;D;$c$st"
    }
    $loc = $executionContext.SessionState.Path.CurrentLocation
    if ($loc.Provider.Name -eq 'FileSystem') {
      $u = [System.Uri]::new($loc.ProviderPath)
      $h = if ($u.Host) { $u.Host } else { $env:COMPUTERNAME }
      $p = $u.AbsolutePath
      if (-not $p.StartsWith('/')) { $p = '/' + $p }
      $out += "$e]7;file://$h$p$st"
    }
    $text = & $global:__atlantis.Prompt
    $global:LASTEXITCODE = $code
    $global:__atlantis.Ran = $true
    "$out$e]133;A$st$text$e]133;B$st"
  }
  if (Get-Command Set-PSReadLineKeyHandler -ErrorAction SilentlyContinue) {
    $enter = $null
    try {
      $enter = Get-PSReadLineKeyHandler -Bound -ErrorAction Stop | Where-Object { $_.Key -eq 'Enter' } | Select-Object -First 1
    } catch {}
    if ($enter -and $enter.Function -eq 'AcceptLine') {
      Set-PSReadLineKeyHandler -Chord Enter -ScriptBlock {
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        [Console]::Write("$([char]27)]133;C$([char]27)\")
      }
    }
  }
}`

// shellIntegrationOff: ATLANTIS_SHELL_INTEGRATION=0 (in the server's
// environment) starts shells as they are.
func shellIntegrationOff() bool {
	v := strings.ToLower(os.Getenv("ATLANTIS_SHELL_INTEGRATION"))
	return v == "0" || v == "off" || v == "false" || v == "no"
}

// shellCommand is the shell, as Windows Terminal starts it; PowerShell
// with its integration (psIntegration), run after the profile.
func shellCommand(shell string) *exec.Cmd {
	base := strings.ToLower(filepath.Base(shell))
	if (base != "powershell.exe" && base != "pwsh.exe" && base != "powershell" && base != "pwsh") || shellIntegrationOff() {
		return exec.Command(shell)
	}
	u := utf16.Encode([]rune(psIntegration))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return exec.Command(shell, "-NoExit", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
}

var fileURLPath = regexp.MustCompile(`^/[A-Za-z]:([/\\]|$)`)

// windowsDir: a directory as a client may send it, the path of a file://
// URL from OSC 7 (/C:/Users/me), as Windows has it (C:/Users/me).
func windowsDir(dir string) string {
	if fileURLPath.MatchString(dir) {
		return dir[1:]
	}
	return dir
}
