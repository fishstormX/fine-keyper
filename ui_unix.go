//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func detachUI(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
