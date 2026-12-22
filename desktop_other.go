//go:build !darwin && !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func desktopAvailable() bool {
	if runtime.GOOS != "linux" || os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	_, err := os.Stat("/usr/bin/zenity")
	return err == nil
}
func nativeCommand(context.Context) *exec.Cmd { return nil }

func systemLanguages() []string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"} {
		if value := os.Getenv(name); value != "" {
			return strings.Split(value, ":")
		}
	}
	return nil
}
