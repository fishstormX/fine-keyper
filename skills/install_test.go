package skills

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSkills(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", dir)
	}
	_, err := Manage("install", "", true)
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range Status() {
		if state != "installed" {
			t.Fatalf("%s: %s", name, state)
		}
	}
	file := filepath.Join(skillDir("claude"), "SKILL.md")
	if err := os.WriteFile(file, []byte("personal changes"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Manage("uninstall", "", true); err == nil {
		t.Fatal("did not warn")
	}
	data, _ := os.ReadFile(file)
	if string(data) != "personal changes" {
		t.Fatal("local changes lost")
	}
}
