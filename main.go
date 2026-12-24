package main

import (
	"bufio"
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
	"time"
)

const version = "0.1.0-dev"

func usageText() string {
	return `Fine Keyper • ` + tr("Local credentials and approved actions") + `
  keyper init [--manual] [--prompt]            ` + tr("Create a vault (--manual skips the OS keyring)") + `
  keyper ui | unlock [--socket PATH] | lock         ` + tr("Local dashboard / foreground unlock / lock") + `
  keyper ui [start] [--port N] [--no-open] [--socket PATH]
  keyper ui status | stop   ` + tr("Start in background / show URL / stop dashboard") + `
  keyper doctor | version           ` + tr("Inspect environment") + `
  keyper add NAME [--mode managed|manual] [--fields token,username]
                  [--group default] [--tags work,api] [--description TEXT]
  keyper update NAME [...]          ` + tr("Replace all fields and revoke approvals") + `
  keyper list | delete NAME | enable NAME | disable NAME
  keyper group list | group create NAME
  keyper provider list | provider show NAME
  keyper action list | show NAME | export NAME | delete NAME | disable NAME
  keyper action create NAME [--template github] [--credential NAME]
  keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]
  keyper action request FILE [--script FILE.py]   ` + tr("Submit without a password") + `
  keyper policy add NAME --credential NAME --host HOST --method METHOD
                  [--path /exact] [--field token] [--header Authorization]
  keyper policy list | disable NAME
  keyper action edit NAME | approve NAME [--allow-plaintext] | test NAME
  keyper run NAME [--input field=value ...]
  keyper access apply FILE.yaml | show | reset
  keyper role setup [--no-open] --json   ` + tr("Open the local role form and return a ticket.") + `
  keyper --role ROLE credential setup NAME [--fields token,username] [--no-open] --json
                                  ` + tr("Open a managed credential form. Only the owner enters values.") + `
  keyper role request [--no-open] [--role NAME] [--socket PATH] [--wait]  ` + tr("Request a new role. Only the owner can name and approve it.") + `
  keyper roles [--socket PATH]     ` + tr("List available named roles and effective permissions") + `
  keyper permissions [OP] [--role NAME] [--socket PATH]
  keyper approve ID [--role NAME] [--socket PATH]  ` + tr("Request desktop review or show the owner’s terminal command. Never runs the action.") + `
  keyper approvals list | show ID | approve ID [--allow-plaintext] | reject ID
  keyper approvals status ID [--wait --timeout SECONDS]
  keyper approvals watch [--popup]  ` + tr("Optional recovery only") + `
  keyper audit list [--owner]
  keyper skill install|status|uninstall [--all | --agent NAME]
` + strings.Join([]string{
		tr("Permissions: deny, ask (password), ask_no_password (confirmation only), allow."),
		tr("Manual credentials can only be revealed in the dashboard."),
		tr("Use --owner with the vault password for local management. Delegated reviewers use approvals list --reviewer."),
		tr("The dashboard opens at http://127.0.0.1:17861 by default. Use --no-open to skip the browser."),
		tr("Manage users and roles in keyper ui → Settings → Access & approvals."),
		tr("Select a role with --role NAME and an OS-authenticated service with --socket PATH."),
		tr("Use --wait [--timeout SECONDS] to wait for approval. Resume a run with --ticket ID."),
		tr("Eligible HTTPS requests prompt immediately on the owner desktop. No watcher required."),
		tr("init --prompt requires a secure window and never reads terminal input."),
		tr("macOS/Windows use native secure input. --terminal, SSH and headless sessions skip dialogs."),
		tr("--json only formats output. Use --json --terminal for JSON without native dialogs."),
		tr("Code approval needs a terminal and exact name."),
		tr("approvals watch follows changes in a terminal. watch --popup reviews pending HTTPS tickets once."),
		tr("import --approve validates and confirms once. action test sends nothing. run requires approval."),
		tr("Language follows the system. Override with KEYPER_LANG (en, zh, ja, ko, es, fr)."),
	}, "\n")
}

func main() {
	args := os.Args[1:]
	if slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		fmt.Println(usageText())
		return
	}
	jsonMode := slices.Contains(args, "--json")
	data, err := cli(args)
	if err != nil {
		if jsonMode {
			json.NewEncoder(os.Stderr).Encode(map[string]string{"error": localError(err.Error())})
		} else {
			fmt.Fprintln(os.Stderr, localError(err.Error()))
		}
		os.Exit(1)
	}
	if data == nil {
		data = map[string]bool{"ok": true}
	}
	if d, ok := data.(Decision); ok && !jsonMode && d.OwnerCommand != "" {
		fmt.Println(d.Message)
		fmt.Println(d.OwnerCommand)
		return
	}
	if s, ok := data.(uiStatus); ok && !jsonMode {
		fmt.Println(s.String())
		return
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
	o, a, err := options(a)
	if err != nil {
		return nil, err
	}
	op, name := arg(a, 0), arg(a, 1)
	switch op {
	case "", "help":
		return usageText(), nil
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
	remote := o.socket != "" && op != "unlock" && op != "ui"
	v := &Vault{remote: true, socket: o.socket, role: o.role, id: "peer"}
	if !remote {
		v, err = openVault(home())
		if err != nil {
			return nil, err
		}
		defer v.db.Close()
		v.socket, v.role = o.socket, o.role
	}
	if !o.terminal && !remoteSession() && !has(a, "--reviewer") {
		v.dialog = systemDialog
	}
	if remote && op == "approvals" {
		v.dialog = nil
	}
	v.purpose = op
	if validName.MatchString(name) {
		v.purpose += " " + name
	}
	scoped := remote || o.role != ""
	if scoped && !slices.Contains([]string{"doctor", "list", "role", "roles", "credential", "permissions", "approve", "approvals", "run", "action", "add", "update", "delete", "enable", "disable"}, op) {
		return nil, forbidden
	}
	switch op {
	case "doctor":
		if remote {
			ready, err := v.local(Job{Op: "ready"})
			return map[string]any{"product": "fine-keyper", "version": version, "locked": err != nil || ready != true, "service": true}, nil
		}
		_, on := v.running()
		ready, err := v.local(Job{Op: "ready"})
		return map[string]any{"product": "fine-keyper", "version": version, "platform": runtime.GOOS, "initialized": v.id != "", "keyring_configured": v.system, "locked": err != nil || ready != true, "service": on, "python": pythonPath(), "skills": skillStatus()}, nil
	case "init":
		if v.id != "" {
			return nil, errors.New("vault already exists")
		}
		v.promptOnly = has(a, "--prompt")
		for _, opt := range a[1:] {
			if opt != "--prompt" && opt != "--manual" {
				return nil, invalid
			}
		}
		p, err := v.input("New vault password (12+ characters)", true)
		if err != nil {
			return nil, err
		}
		if err = v.init(p, has(a, "--manual")); err != nil {
			return nil, err
		}
		return map[string]any{"system_keyring": v.system, "next": "keyper ui"}, nil
	}
	if v.id == "" {
		return nil, errors.New("run keyper init first")
	}
	if data, err, ok := v.delegated(a, o); ok {
		return data, err
	}
	j := Job{Op: op, Name: name}
	switch op {
	case "access":
		return v.configure(a[1:])
	case "credential", "role":
		o.noOpen = has(a, "--no-open")
		a = slices.DeleteFunc(a, func(s string) bool { return s == "--no-open" })
		if op == "credential" {
			if name != "setup" || (len(a) != 3 && (len(a) != 5 || a[3] != "--fields")) {
				return nil, invalid
			}
			job, err := credentialSetup(a[2], strings.Split(flag(a, "fields", "token"), ","))
			if err != nil {
				return nil, err
			}
			return v.dispatchCLI(job, o)
		}
		if name == "setup" {
			if len(a) != 2 || scoped || o.wait != 0 {
				return nil, invalid
			}
			if _, ok := v.running(); !ok {
				if _, err := v.dashboard([]string{"start", "--no-open"}, o); err != nil {
					return nil, err
				}
			}
			return v.dispatchCLI(Job{Op: "role.setup"}, o)
		}
		if len(a) != 2 || name != "request" {
			return nil, invalid
		}
		return v.dispatchCLI(Job{Op: "role.request"}, o)
	case "roles":
		if len(a) != 1 || o.role != "" || o.wait != 0 {
			return nil, invalid
		}
		return v.local(Job{Op: "roles"})
	case "approve":
		if len(a) != 2 || o.wait != 0 {
			return nil, invalid
		}
		return v.requestOwnerReview(name)
	case "permissions":
		r, err := v.permissions()
		if err != nil {
			return nil, err
		}
		if name != "" {
			mode, ok := r.Permissions[name]
			if !ok {
				return nil, errors.New("unknown operation")
			}
			r.Permissions = Grants{name: mode}
		}
		return r, nil
	case "approvals":
		if name == "status" && o.wait > 0 {
			if len(a) != 3 {
				return nil, invalid
			}
			return v.waitForStatus(a[2], time.Now().Add(o.wait))
		}
		return v.approvals(a[1:])
	case "ui":
		return v.dashboard(a[1:], o)
	case "unlock":
		p, err := v.input("Vault password", false)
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
		return v.dispatchCLI(j, o)
	case "policy":
		return managePolicy(v, a[1:])
	case "list", "audit", "action", "group":
		if op == "action" && name == "request" {
			job, _, err := importOptions(a[2:], true)
			if err != nil {
				return nil, err
			}
			return v.dispatchCLI(Job{Op: "action.request", Source: job.Source, verify: func() bool {
				current, _, err := importOptions(a[2:], true)
				return err == nil && current.Source == job.Source
			}}, o)
		}
		if op == "action" && name != "list" && name != "show" && name != "export" {
			if scoped {
				return nil, forbidden
			}
			return manageAction(v, a[1:])
		}
		if op == "group" && name == "create" {
			j.Name = arg(a, 2)
			break
		}
		if op == "audit" && o.owner {
			pw, err := v.input("Vault password", false)
			if err != nil {
				return nil, err
			}
			keys, err := v.auth(pw)
			if err != nil {
				return nil, err
			}
			defer clear(keys)
			s, _, err := v.read(keys[:32])
			return s.Audit, err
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
					out[n] = map[string]any{"type": x.Type, "description": x.Description, "credential": x.Credential, "approved": b.Approved != "", "plaintext": x.plaintext(), "requested": b.Requested, "rule": b.Rule}
				}
				return out, nil
			}
			b, ok := c.Actions[arg(a, 2)]
			if !ok {
				return nil, errAction
			}
			return b.Source, nil
		}
	case "get":
		return nil, errors.New("Manual credentials can only be revealed in the dashboard.")
	case "add", "update", "delete", "enable", "disable":
		if !validName.MatchString(name) {
			return nil, invalid
		}
	default:
		return nil, errors.New("unknown command; see keyper --help")
	}
	p, err := v.input("Vault password", false)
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
			val, err := v.input(k, false)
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
		return Job{}, errors.New("usage: keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]")
	}
	source, err := readAction(args[0])
	if err != nil {
		return Job{}, err
	}
	if len(args) == 1 {
		return composeAction(source, nil)
	}
	script, err := readAction(args[2])
	if err != nil {
		return Job{}, err
	}
	return composeAction(source, &script)
}

func composeAction(source string, python *string) (Job, error) {
	var script string
	if python != nil {
		script = *python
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
	p, err := v.input("Vault password", false)
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(p)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	if err := v.drain(keys[:32]); err != nil {
		return nil, err
	}
	s, _, err := v.read(keys[:32])
	if err != nil {
		return nil, err
	}
	j := Job{Op: "action." + op, Name: n}
	switch op {
	case "import":
		var approve bool
		j, approve, err = importOptions(a[1:], false)
		if err != nil {
			return nil, err
		}
		if approve {
			j.Op = "action.import"
			j.Previous = s.Actions[j.Name]
			review, err := s.review(j.Name, j.Source)
			if err != nil {
				return nil, fmt.Errorf("nothing imported: %w", err)
			}
			if err = confirmReview(&j, review, os.Stdin, os.Stderr); err != nil {
				return nil, err
			}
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
		r, err := s.review(n, b.Source)
		if err != nil {
			return nil, err
		}
		if op == "test" {
			return map[string]any{"valid": true, "approved": s.approved(n, b), "digest": r.Digest, "inject": r.Inject}, nil
		}
		j.Op = "action.approve"
		j.passwordVerified = true
		j.AllowPlaintext = has(a[2:], "--allow-plaintext")
		if err = confirmReview(&j, r, os.Stdin, os.Stderr); err != nil {
			return nil, err
		}
	case "disable", "delete":
	default:
		return nil, errAction
	}
	return v.admin(j, keys)
}
func importOptions(args []string, request bool) (Job, bool, error) {
	var approve, allow bool
	var file, script string
	for i := 0; i < len(args); i++ {
		switch {
		case !request && args[i] == "--approve" && !approve:
			approve = true
		case !request && args[i] == "--allow-plaintext" && !allow:
			allow = true
		case args[i] == "--script" && script == "" && i+1 < len(args):
			i++
			script = args[i]
			if script == "" || strings.HasPrefix(script, "--") {
				return Job{}, false, errAction
			}
		case !strings.HasPrefix(args[i], "-") && file == "":
			file = args[i]
		default:
			return Job{}, false, errors.New("invalid action options; see keyper --help")
		}
	}
	if file == "" || allow && !approve {
		return Job{}, false, errors.New("provide an action file; --allow-plaintext requires --approve")
	}
	files := []string{file}
	if script != "" {
		files = append(files, "--script", script)
	}
	j, err := importAction(files)
	j.AllowPlaintext = allow
	return j, approve, err
}

func confirmReview(j *Job, r Review, in io.Reader, out io.Writer) error {
	if f, ok := in.(*os.File); ok && !term.IsTerminal(int(f.Fd())) {
		return errors.New("approval requires an interactive terminal")
	}
	fmt.Fprintf(out, "%s %s (%s) • %s\n%s\n", tr("Review action"), j.Name, r.Type, r.Digest, r.Source)
	if r.Type == "python" {
		fmt.Fprintln(out, tr("Python executes as your OS account. Review the full script."))
	}
	if len(r.Inject) > 0 {
		fmt.Fprintf(out, "%s [%s]\n", tr("This Python script can store or send these plaintext fields anywhere."), strings.Join(r.Inject, ", "))
		if !j.AllowPlaintext {
			return errors.New("review the script, then approve with --allow-plaintext to grant access")
		}
	}
	strict := r.Type != "http" || len(r.Inject) > 0
	if strict {
		fmt.Fprint(out, tr("Type the exact action name to approve")+": ")
	} else {
		fmt.Fprint(out, tr("Review destination and data. Approve? [Y/n]")+" ")
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	answer := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if err != nil || strict && answer != j.Name || !strict && answer != "" && !strings.EqualFold(answer, "y") {
		return errors.New("cancelled; no changes saved")
	}
	j.Digest, j.Updated, j.Confirm = r.Digest, r.Updated, answer
	return nil
}

func managePolicy(v *Vault, args []string) (any, error) {
	op, name := arg(args, 0), arg(args, 1)
	if op == "list" {
		if v.configured() {
			pw, err := v.input("Vault password", false)
			if err != nil {
				return nil, err
			}
			keys, err := v.auth(pw)
			if err != nil {
				return nil, err
			}
			defer clear(keys)
			s, _, err := v.read(keys[:32])
			return s.Policies, err
		}
		c, err := catalog(v)
		if c.Policies == nil {
			c.Policies = map[string]Policy{}
		}
		return c.Policies, err
	}
	j := Job{Op: "policy." + op, Name: name}
	if !validName.MatchString(name) {
		return nil, invalid
	}
	switch op {
	case "add":
		opts := map[string]string{"--credential": "", "--host": "", "--method": "", "--field": "token", "--header": "authorization", "--path": ""}
		seen := map[string]bool{}
		for i := 2; i < len(args); i += 2 {
			k := args[i]
			if _, ok := opts[k]; !ok || seen[k] || arg(args, i+1) == "" || strings.HasPrefix(args[i+1], "--") {
				return nil, errors.New("invalid policy options; see keyper --help")
			}
			seen[k] = true
			opts[k] = args[i+1]
		}
		j.Policy = Policy{Name: name, Credential: opts["--credential"], Host: strings.ToLower(opts["--host"]), Method: strings.ToUpper(opts["--method"]), Field: opts["--field"], Header: strings.ToLower(opts["--header"]), Path: opts["--path"]}
	case "disable":
		if len(args) != 2 {
			return nil, errAction
		}
	default:
		return nil, errors.New("use policy add, list or disable")
	}
	pw, err := v.input("Vault password", false)
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(pw)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	if op == "add" {
		s, _, err := v.read(keys[:32])
		if err != nil {
			return nil, err
		}
		if err = j.Policy.check(&s); err != nil {
			return nil, err
		}
		data, _ := json.MarshalIndent(j.Policy, "", "  ")
		fmt.Fprintf(os.Stderr, "%s\n%s\n%s: ", tr("Auto-approve matching HTTPS requests. An omitted path grants ALL paths."), data, tr("Type the rule name to enable"))
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, errors.New("policy approval requires an interactive terminal")
		}
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimRight(answer, "\r\n") != name {
			return nil, errors.New("cancelled")
		}
	}
	return v.admin(j, keys)
}
