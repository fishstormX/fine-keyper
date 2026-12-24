package skills

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed fine-keyper
var skillFiles embed.FS

const service = "fine-keyper"

var roots = map[string]string{
	"codex": ".agents", "pi": ".agents", "cursor": ".agents", "antigravity": ".agents", "opencode": ".agents", "dsh": ".agents", "claude": ".claude", "hermes": ".hermes",
}

func skillDir(agent string) string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, roots[agent], "skills", service)
}

func digestDir(dir string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("unexpected link")
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == ".keyper" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s:%x\n", filepath.ToSlash(rel), sha256.Sum256(data))
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil)), err
}

func skillState(path string) string {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil || !fi.IsDir() {
		return "conflict"
	}
	b, err := os.ReadFile(filepath.Join(path, ".keyper"))
	if err != nil {
		return "unmanaged"
	}
	sum, err := digestDir(path)
	if err != nil || subtle.ConstantTimeCompare(b, []byte(service+":"+sum)) != 1 {
		return "modified"
	}
	return "installed"
}

func Status() map[string]string {
	out := make(map[string]string, len(roots))
	byPath := map[string]string{}
	for agent := range roots {
		path := skillDir(agent)
		if _, ok := byPath[path]; !ok {
			byPath[path] = skillState(path)
		}
		out[agent] = byPath[path]
	}
	return out
}

func installSkill(path string) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".keyper-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	sub, _ := fs.Sub(skillFiles, service)
	if err = os.CopyFS(tmp, sub); err != nil {
		return err
	}
	sum, err := digestDir(tmp)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(tmp, ".keyper"), []byte(service+":"+sum), 0600); err != nil {
		return err
	}
	state := skillState(path)
	if state == "absent" {
		return os.Rename(tmp, path)
	}
	if state != "installed" {
		return errors.New("existing skill preserved")
	}
	old := tmp + "-old"
	if err = os.Rename(path, old); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Rename(old, path)
		return err
	}
	return os.RemoveAll(old)
}

func Manage(op, agent string, all bool) (map[string]string, error) {
	if agent != "" && roots[agent] == "" {
		return nil, errors.New("unsupported agent")
	}
	if op == "status" {
		return Status(), nil
	}
	if op != "install" && op != "uninstall" || agent == "" && !all {
		return nil, errors.New("choose install or uninstall and --agent NAME or --all")
	}
	if _, err := os.UserHomeDir(); err != nil {
		return nil, err
	}
	dirs := map[string]bool{}
	for k := range roots {
		if agent == "" || k == agent {
			dirs[skillDir(k)] = true
		}
	}
	var problems []string
	for dir := range dirs {
		state := skillState(dir)
		if state != "absent" && state != "installed" {
			problems = append(problems, dir+" preserved ("+state+")")
			continue
		}
		var err error
		if op == "install" {
			err = installSkill(dir)
		} else if state == "installed" {
			err = os.RemoveAll(dir)
		}
		if err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, errors.New(strings.Join(problems, "; "))
	}
	return Status(), nil
}
