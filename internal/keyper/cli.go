package keyper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
	"github.com/fishstormX/fine-keyper/providers"
	"github.com/fishstormX/fine-keyper/sdk"
	"github.com/fishstormX/fine-keyper/skills"
)

const version = "0.1.0-dev"

func Main() {
	args := os.Args[1:]
	if slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		fmt.Println(usageText())
		return
	}
	jsonMode := slices.Contains(args, "--json")
	data, err := cli(args)
	if err != nil {
		if jsonMode {
			json.NewEncoder(os.Stderr).Encode(map[string]string{"error": i18n.Error(err.Error())})
		} else {
			fmt.Fprintln(os.Stderr, i18n.Error(err.Error()))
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
		return skills.Manage(name, flag(a[1:], "agent", ""), has(a[1:], "--all"))
	case "provider":
		t := providers.Templates()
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
		return nil, action.ErrInvalid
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
	if !o.terminal && !native.RemoteSession() && !has(a, "--reviewer") {
		v.dialog = native.Show
	}
	if remote && op == "approvals" {
		v.dialog = nil
	}
	v.purpose = op
	if identity.ValidName(name) {
		v.purpose += " " + name
	}
	scoped := remote || o.role != ""
	if scoped && !slices.Contains([]string{"doctor", "list", "role", "roles", "credential", "permissions", "approve", "approvals", "run", "action", "add", "update", "delete", "enable", "disable"}, op) {
		return nil, identity.ErrForbidden
	}
	switch op {
	case "doctor":
		if remote {
			ready, err := v.local(Job{Op: "ready"})
			return map[string]any{"product": "fine-keyper", "version": version, "locked": err != nil || ready != true, "service": true}, nil
		}
		_, on := v.running()
		ready, err := v.local(Job{Op: "ready"})
		return map[string]any{"product": "fine-keyper", "version": version, "platform": runtime.GOOS, "initialized": v.id != "", "keyring_configured": v.system, "locked": err != nil || ready != true, "service": on, "python": sdk.PythonPath(), "skills": skills.Status()}, nil
	case "init":
		if v.id != "" {
			return nil, errors.New("vault already exists")
		}
		v.promptOnly = has(a, "--prompt")
		for _, opt := range a[1:] {
			if opt != "--prompt" && opt != "--manual" {
				return nil, identity.ErrInvalidName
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
				return nil, identity.ErrInvalidName
			}
			job, err := credentialSetup(a[2], strings.Split(flag(a, "fields", "token"), ","))
			if err != nil {
				return nil, err
			}
			return v.dispatchCLI(job, o)
		}
		if name == "setup" {
			if len(a) != 2 || scoped || o.wait != 0 {
				return nil, identity.ErrInvalidName
			}
			if _, ok := v.running(); !ok {
				if _, err := v.dashboard([]string{"start", "--no-open"}, o); err != nil {
					return nil, err
				}
			}
			return v.dispatchCLI(Job{Op: "role.setup"}, o)
		}
		if len(a) != 2 || name != "request" {
			return nil, identity.ErrInvalidName
		}
		return v.dispatchCLI(Job{Op: "role.request"}, o)
	case "roles":
		if len(a) != 1 || o.role != "" || o.wait != 0 {
			return nil, identity.ErrInvalidName
		}
		return v.local(Job{Op: "roles"})
	case "approve":
		if len(a) != 2 || o.wait != 0 {
			return nil, identity.ErrInvalidName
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
				return nil, identity.ErrInvalidName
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
			if a[i] != "--input" || !ok || !identity.ValidField(k) {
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
				return nil, identity.ErrForbidden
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
					x, _ := action.Parse(b.Source)
					out[n] = map[string]any{"type": x.Type, "description": x.Description, "credential": x.Credential, "approved": b.Approved != "", "plaintext": x.Plaintext(), "requested": b.Requested, "rule": b.Rule}
				}
				return out, nil
			}
			b, ok := c.Actions[arg(a, 2)]
			if !ok {
				return nil, action.ErrInvalid
			}
			return b.Source, nil
		}
	case "get":
		return nil, errors.New("Manual credentials can only be revealed in the dashboard.")
	case "add", "update", "delete", "enable", "disable":
		if !identity.ValidName(name) {
			return nil, identity.ErrInvalidName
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
			if !identity.ValidField(k) {
				return nil, identity.ErrInvalidName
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
