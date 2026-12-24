package providers

import (
	"embed"
	"runtime"
	"strings"
)

//go:embed *.yaml
var files embed.FS

func Templates() map[string]string {
	out := map[string]string{}
	entries, _ := files.ReadDir(".")
	for _, e := range entries {
		b, _ := files.ReadFile(e.Name())
		source := string(b)
		if runtime.GOOS == "windows" && e.Name() == "command.yaml" {
			source = strings.Replace(source, "/absolute/path/to/trusted-program", `C:\path\to\trusted-program.exe`, 1)
		}
		out[strings.TrimSuffix(e.Name(), ".yaml")] = source
	}
	return out
}
