package sdk

import (
	_ "embed"
	"os/exec"
	"runtime"
)

//go:embed python/keyper.py
var bootstrap string

func Bootstrap() string { return bootstrap }

func PythonPath() string {
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python.exe", "python3.exe"}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}
