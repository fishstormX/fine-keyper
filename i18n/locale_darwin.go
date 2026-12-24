package i18n

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

func systemLanguages() []string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
	if err == nil {
		return strings.FieldsFunc(string(out), func(r rune) bool {
			return strings.ContainsRune("()\", \t\r\n", r)
		})
	}
	return []string{os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")}
}
