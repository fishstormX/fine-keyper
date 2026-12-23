//go:build !windows

package main

import (
	"os/exec"
	"runtime"
	"syscall"
)

func detachUI(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func openURLCommand(url string) *exec.Cmd {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("/usr/bin/open", url)
	case "linux":
		return exec.Command("/usr/bin/xdg-open", url)
	default:
		return nil
	}
}
