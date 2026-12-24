//go:build !darwin && !windows

package i18n

import (
	"os"
	"strings"
)

func systemLanguages() []string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"} {
		if value := os.Getenv(name); value != "" {
			return strings.Split(value, ":")
		}
	}
	return nil
}
