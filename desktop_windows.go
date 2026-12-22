package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func desktopAvailable() bool {
	var session uint32
	if windows.ProcessIdToSessionId(uint32(os.Getpid()), &session) != nil || session == 0 {
		return false
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	kind, _, err := k.GetStringValue("InstallationType")
	if err != nil || !(strings.EqualFold(kind, "Client") || strings.EqualFold(kind, "Server")) {
		return false
	}
	user := windows.NewLazySystemDLL("user32.dll")
	open := user.NewProc("OpenInputDesktop")
	closeDesktop := user.NewProc("CloseDesktop")
	if open.Find() != nil || closeDesktop.Find() != nil {
		return false
	}
	desktop, _, _ := open.Call(0, 0, 0x0101) // DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS
	if desktop == 0 {
		return false
	}
	closeDesktop.Call(desktop)
	return true
}
func nativeCommand(ctx context.Context) *exec.Cmd {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-STA", "-Command", windowsScript)
	cmd.Dir = dir
	return cmd
}

func systemLanguages() []string {
	langs, _ := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	return langs
}
