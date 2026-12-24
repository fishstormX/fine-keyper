package native

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func desktopAvailable() bool {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", "managername").Output()
	return err == nil && strings.TrimSpace(string(out)) == "Aqua"
}

func nativeCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e", macScript)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	return cmd
}
