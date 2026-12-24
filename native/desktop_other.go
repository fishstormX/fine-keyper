//go:build !darwin && !windows

package native

import (
	"context"
	"os"
	"os/exec"
	"runtime"
)

func desktopAvailable() bool {
	if runtime.GOOS != "linux" || os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	_, err := os.Stat("/usr/bin/zenity")
	return err == nil
}

func nativeCommand(context.Context) *exec.Cmd { return nil }
