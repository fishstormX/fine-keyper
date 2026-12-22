package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
)

const version = "0.1.0-dev"
const usage = `Fine Keyper • local credentials and approved actions
  keyper init [--manual]            Create a vault (skip OS keyring with --manual)
  keyper ui | unlock | lock         Local dashboard / foreground unlock / lock
  keyper doctor | version           Inspect environment
  keyper add NAME [--mode managed|manual] [--fields token,username]
                  [--group default] [--tags work,api] [--description TEXT]
  keyper update NAME [same flags]   Replace all fields; invalidates approvals
  keyper list | get NAME | delete NAME | enable NAME | disable NAME
  keyper group list | group create NAME
  keyper provider list | provider show NAME
  keyper action list | show NAME | export NAME | delete NAME | disable NAME
  keyper action create NAME [--template github] [--credential NAME]
  keyper action import FILE [--script FILE.py]
  keyper action edit NAME | approve NAME [--allow-plaintext] | test NAME
  keyper run NAME [--input field=value ...]
  keyper audit list
  keyper skill install|status|uninstall [--all | --agent NAME]
Use --json for structured output. Management requires an interactive terminal.
Action test validates without sending. Run executes only approved actions.`

func main() {
	args := os.Args[1:]
	jsonMode := false
	var words []string
	for _, x := range args {
		if x == "--json" {
			jsonMode = true
		} else if x == "--help" || x == "-h" {
			fmt.Println(usage)
			return
		} else {
			words = append(words, x)
		}
	}
	data, err := cli(words)
	if err != nil {
		if jsonMode {
			json.NewEncoder(os.Stderr).Encode(map[string]string{"error": err.Error()})
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
	if data == nil {
		data = map[string]bool{"ok": true}
	}
	if s, ok := data.(string); ok && !jsonMode {
		fmt.Println(s)
		return
	}
	enc := json.NewEncoder(os.Stdout)
	if !jsonMode {
		enc.SetIndent("", "  ")
	}
	_ = enc.Encode(data)
}
func secret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("interactive terminal required; use keyper ui for local entry")
	}
	fmt.Fprint(os.Stderr, prompt+": ")
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil || len(raw) == 0 {
		return "", errors.New("input cancelled or empty")
	}
	defer clear(raw)
	return string(raw), nil
}
func arg(a []string, i int) string {
	if len(a) > i {
		return a[i]
	}
	return ""
}
func flag(a []string, k, def string) string {
	for i, v := range a {
		if v == "--"+k {
			return arg(a, i+1)
		}
	}
	return def
}
func has(a []string, x string) bool {
	for _, v := range a {
		if v == x {
			return true
		}
	}
	return false
}
func catalog(v *Vault) (Catalog, error) {
	var c Catalog
	x, err := v.local(Job{Op: "list"})
	if err != nil {
		return c, err
	}
	if t, ok := x.(Catalog); ok {
		return t, nil
	}
	b, _ := json.Marshal(x)
	err = json.Unmarshal(b, &c)
	return c, err
}
func cli(a []string) (any, error) {
	op, name := arg(a, 0), arg(a, 1)
	switch op {
	case "", "help":
		return usage, nil
	case "version", "--version":
		return version, nil
	case "skill":
		return skills(a[1:])
	case "provider":
		t := templates()
		if name == "show" && t[arg(a, 2)] != "" {
			return t[arg(a, 2)], nil
		}
		if name == "list" {
			names := []string{}
			for k := range t {
				names = append(names, k)
			}
			sort.Strings(names)
			return names, nil
		}
		return nil, errAction
	}
	v, err := openVault(home())
	if err != nil {
		return nil, err
	}
	defer v.db.Close()
	switch op {
	case "doctor":
		_, on := v.running()
		ready, err := v.local(Job{Op: "ready"})
		return map[string]any{"product": "fine-keyper", "version": version, "platform": runtime.GOOS, "initialized": v.id != "", "keyring_configured": v.system, "locked": err != nil || ready != true, "service": on, "python": pythonPath(), "skills": skillStatus()}, nil
	case "init":
		if v.id != "" {
			return nil, errors.New("vault already exists")
		}
		p, err := secret("New vault password (12+ characters)")
		if err != nil {
			return nil, err
		}
		again, err := secret("Confirm password")
		if err != nil || p != again {
			return nil, errors.New("passwords do not match")
		}
		if err = v.init(p, has(a, "--manual")); err != nil {
			return nil, err
		}
		return map[string]any{"system_keyring": v.system, "next": "keyper ui"}, nil
	}
	if v.id == "" {
		return nil, errors.New("run keyper init first")
	}
	j := Job{Op: op, Name: name}
	switch op {
	case "ui":
		return nil, v.serve("")
	case "unlock":
		p, err := secret("Vault password")
		if err != nil {
			return nil, err
		}
		return nil, v.serve(p)
	case "lock":
		return v.local(j)
	case "run":
		j.Values = map[string]string{}
		for i := 2; i < len(a); i += 2 {
			k, x, ok := strings.Cut(arg(a, i+1), "=")
			if a[i] != "--input" || !ok || !fieldName.MatchString(k) {
				return nil, errors.New("use --input name=value")
			}
			j.Values[k] = x
		}
		return v.local(j)
	case "list", "audit", "action", "group":
		if op == "action" && name != "list" && name != "show" && name != "export" {
			return manageAction(v, a[1:])
		}
		if op == "group" && name == "create" {
			j.Name = arg(a, 2)
			break
		}
		c, err := catalog(v)
		if err != nil {
			return nil, err
		}
		switch op {
		case "list":
			return c.Items, nil
		case "audit":
			return c.Audit, nil
		case "group":
			return c.Groups, nil
		case "action":
			if name == "list" {
				out := map[string]any{}
				for n, b := range c.Actions {
					x, _ := parse(b.Source)
					out[n] = map[string]any{"type": x.Type, "credential": x.Credential, "approved": b.Approved != "", "plaintext": x.Type == "command" || len(x.Inject) > 0}
				}
				return out, nil
			}
			b, ok := c.Actions[arg(a, 2)]
			if !ok {
				return nil, errAction
			}
			return b.Source, nil
		}
	case "add", "update", "get", "delete", "enable", "disable":
		if !validName.MatchString(name) {
			return nil, invalid
		}
	default:
		return nil, errors.New("unknown command; see keyper --help")
	}
	p, err := secret("Vault password")
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(p)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	if op == "add" || op == "update" {
		c := Credential{Name: name, Mode: "managed", Group: "default", Fields: []string{"token"}}
		if op == "update" {
			s, _, err := v.read(keys[:32])
			if err != nil {
				return nil, err
			}
			e, ok := s.Items[name]
			if !ok {
				return nil, errors.New("credential not found")
			}
			c = e.Credential
		}
		c.Group = flag(a, "group", c.Group)
		c.Mode = flag(a, "mode", c.Mode)
		c.Description = flag(a, "description", c.Description)
		if tags := flag(a, "tags", ""); tags != "" {
			c.Tags = strings.Split(tags, ",")
		}
		j.Item = c
		j.Values = map[string]string{}
		for _, k := range strings.Split(flag(a, "fields", strings.Join(c.Fields, ",")), ",") {
			if !fieldName.MatchString(k) {
				return nil, invalid
			}
			val, err := secret(k)
			if err != nil {
				return nil, err
			}
			j.Values[k] = val
		}
	}
	return v.admin(j, keys)
}
func readAction(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if len(b) > 256<<10 {
		return "", errors.New("action file exceeds 256 KiB")
	}
	return string(b), err
}

// Import Python as a literal in the reviewed action. No live file reference
// survives import, so execution and approval always use the same snapshot.
func importAction(args []string) (Job, error) {
	if len(args) != 1 && (len(args) != 3 || args[1] != "--script" || args[2] == "") {
		return Job{}, errors.New("usage: keyper action import FILE [--script FILE.py]")
	}
	source, err := readAction(args[0])
	if err != nil {
		return Job{}, err
	}
	var script string
	if len(args) == 3 {
		script, err = readAction(args[2])
		if err != nil {
			return Job{}, err
		}
		script = strings.ReplaceAll(strings.TrimPrefix(script, "\ufeff"), "\r\n", "\n")
		if strings.TrimSpace(script) == "" {
			return Job{}, errors.New("empty Python script")
		}
		script = strings.TrimRight(script, "\n") + "\n"
		indented := strings.ReplaceAll(strings.TrimSuffix(script, "\n"), "\n", "\n  ")
		source += "\nscript: |2\n  " + indented + "\n"
	}
	x, err := parse(source)
	if err != nil {
		return Job{}, err
	}
	if script != "" && (x.Type != "python" || x.Script != script) {
		return Job{}, errors.New("--script requires a Python template without an inline script")
	}
	return Job{Op: "action.save", Name: x.Name, Source: source}, nil
}

func manageAction(v *Vault, a []string) (any, error) {
	op, n := arg(a, 0), arg(a, 1)
	p, err := secret("Vault password")
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(p)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	s, _, err := v.read(keys[:32])
	if err != nil {
		return nil, err
	}
	j := Job{Op: "action." + op, Name: n}
	switch op {
	case "import":
		j, err = importAction(a[1:])
		if err != nil {
			return nil, err
		}
	case "create", "edit":
		if !validName.MatchString(n) {
			return nil, invalid
		}
		b, exists := s.Actions[n]
		if exists != (op == "edit") {
			return nil, errors.New("check action name or use edit")
		}
		src := b.Source
		if op == "create" {
			template := flag(a, "template", "github")
			src = templates()[template]
			if src == "" {
				return nil, errAction
			}
			credential := flag(a, "credential", template)
			if !validName.MatchString(credential) {
				return nil, invalid
			}
			src = strings.Replace(src, template+".example", n, 1)
			src = strings.Replace(src, "credential: "+template, "credential: "+credential, 1)
		}
		f, err := os.CreateTemp("", "keyper-*.yaml")
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(src)
		f.Close()
		if err != nil {
			return nil, err
		}
		ed := os.Getenv("EDITOR")
		if ed == "" {
			ed = "vi"
			if runtime.GOOS == "windows" {
				ed = "notepad.exe"
			}
		}
		cmd := exec.Command(ed, f.Name())
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err = cmd.Run(); err != nil {
			return nil, err
		}
		j.Source, err = readAction(f.Name())
		if err != nil {
			return nil, err
		}
		j.Op = "action.save"
	case "approve", "test", "enable":
		b, ok := s.Actions[n]
		if !ok {
			return nil, errAction
		}
		x, err := parse(b.Source)
		if err != nil {
			return nil, err
		}
		c, ok := s.Items[x.Credential]
		if !ok || c.Disabled || c.Mode != "managed" {
			return nil, errors.New("missing enabled managed credential")
		}
		for _, field := range x.Inject {
			if !slices.Contains(c.Fields, field) {
				return nil, errors.New("injected field missing from credential")
			}
		}
		sum, err := fingerprint(x, b.Source)
		if err != nil {
			return nil, err
		}
		if op == "test" {
			return map[string]any{"valid": true, "approved": sum == b.Approved, "digest": sum, "inject": x.Inject}, nil
		}
		fmt.Fprintf(os.Stderr, "Review action %s (%s) • %s\n%s\n", n, x.Type, sum, b.Source)
		if x.Type == "command" {
			fmt.Fprintln(os.Stderr, "TRUSTED PROGRAM: receives real plaintext credentials.")
		}
		if x.Type == "python" {
			fmt.Fprintln(os.Stderr, "Python executes as your OS account. Review the full script.")
			if len(x.Inject) > 0 {
				fmt.Fprintf(os.Stderr, "TRUSTED PYTHON: receives plaintext fields [%s] and can send or store them without URL restrictions.\n", strings.Join(x.Inject, ", "))
				if !has(a[2:], "--allow-plaintext") {
					return nil, errors.New("review the script, then approve with --allow-plaintext to grant access")
				}
				j.AllowPlaintext = true
			}
		}
		fmt.Fprint(os.Stderr, "Type the action name to approve: ")
		var answer string
		fmt.Fscanln(os.Stdin, &answer)
		if n != answer {
			return nil, errors.New("cancelled")
		}
		j.Op = "action.approve"
		j.Digest = sum
	case "disable", "delete":
	default:
		return nil, errAction
	}
	return v.admin(j, keys)
}
