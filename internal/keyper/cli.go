package keyper

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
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
	if i := slices.Index(a, "--"+k); i >= 0 {
		return arg(a, i+1)
	}
	return def
}

func catalog(v *Vault) (Catalog, error) {
	return callAs[Catalog](v.local, Job{Op: "list"})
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
		return skills.Manage(name, flag(a, "agent", ""), slices.Contains(a, "--all"))
	case "provider":
		t := providers.Templates()
		if name == "show" && t[arg(a, 2)] != "" {
			return t[arg(a, 2)], nil
		}
		if name == "list" {
			return slices.Sorted(maps.Keys(t)), nil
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
	if !o.terminal && !native.RemoteSession() && !slices.Contains(a, "--reviewer") {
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
		v.promptOnly = slices.Contains(a, "--prompt")
		for _, opt := range a[1:] {
			if opt != "--prompt" && opt != "--manual" {
				return nil, identity.ErrInvalidName
			}
		}
		p, err := v.input("New vault password (12+ characters)", true)
		if err != nil {
			return nil, err
		}
		if err = v.init(p, slices.Contains(a, "--manual")); err != nil {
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
		o.noOpen = slices.Contains(a, "--no-open")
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
			s, err := v.ownerState()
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
	keys, err := v.ownerKeys()
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	if op == "add" || op == "update" {
		c := managedCredential(name, []string{"token"})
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
		c.Mode = flag(a, "mode", c.Mode)
		if err := v.fillCredential(&j, c, a); err != nil {
			return nil, err
		}
	}
	return v.admin(j, keys)
}

func usageText() string {
	return `Fine Keyper • ` + i18n.T("Local credentials and approved actions") + `
  keyper init [--manual] [--prompt]            ` + i18n.T("Create a vault (--manual skips the OS keyring)") + `
  keyper ui | unlock [--socket PATH] | lock         ` + i18n.T("Local dashboard / foreground unlock / lock") + `
  keyper ui [start] [--port N] [--no-open] [--socket PATH]
  keyper ui status | stop   ` + i18n.T("Start in background / show URL / stop dashboard") + `
  keyper doctor | version           ` + i18n.T("Inspect environment") + `
  keyper add NAME [--mode managed|manual] [--fields token,username]
                  [--group default] [--tags work,api] [--description TEXT]
  keyper update NAME [...]          ` + i18n.T("Replace all fields and revoke approvals") + `
  keyper list | delete NAME | enable NAME | disable NAME
  keyper group list | group create NAME
  keyper provider list | provider show NAME
  keyper action list | show NAME | export NAME | delete NAME | disable NAME
  keyper action create NAME [--template github] [--credential NAME]
  keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]
  keyper action request FILE [--script FILE.py]   ` + i18n.T("Submit without a password") + `
  keyper policy add NAME --credential NAME --host HOST --method METHOD
                  [--path /exact] [--field token] [--header Authorization]
  keyper policy list | disable NAME
  keyper action edit NAME | approve NAME [--allow-plaintext] | test NAME
  keyper run NAME [--input field=value ...]
  keyper access apply FILE.yaml | show | reset
  keyper role setup [--no-open] --json   ` + i18n.T("Open the local role form and return a ticket.") + `
  keyper --role ROLE credential setup NAME [--fields token,username] [--no-open] --json
                                  ` + i18n.T("Open a managed credential form. Only the owner enters values.") + `
  keyper role request [--no-open] [--role NAME] [--socket PATH] [--wait]  ` + i18n.T("Request a new role. Only the owner can name and approve it.") + `
  keyper roles [--socket PATH]     ` + i18n.T("List available named roles and effective permissions") + `
  keyper permissions [OP] [--role NAME] [--socket PATH]
  keyper approve ID [--role NAME] [--socket PATH]  ` + i18n.T("Request desktop review or show the owner’s terminal command. Never runs the action.") + `
  keyper approvals list | show ID | approve ID [--allow-plaintext] | reject ID
  keyper approvals status ID [--wait --timeout SECONDS]
  keyper approvals watch [--popup]  ` + i18n.T("Optional recovery only") + `
  keyper audit list [--owner]
  keyper skill install|status|uninstall [--all | --agent NAME]
` + strings.Join([]string{
		i18n.T("Permissions: deny, ask (password), ask_no_password (confirmation only), allow."),
		i18n.T("Manual credentials can only be revealed in the dashboard."),
		i18n.T("Use --owner with the vault password for local management. Delegated reviewers use approvals list --reviewer."),
		i18n.T("The dashboard opens at http://127.0.0.1:17861 by default. Use --no-open to skip the browser."),
		i18n.T("Manage users and roles in keyper ui → Settings → Access & approvals."),
		i18n.T("Select a role with --role NAME and an OS-authenticated service with --socket PATH."),
		i18n.T("Use --wait [--timeout SECONDS] to wait for approval. Resume a run with --ticket ID."),
		i18n.T("Eligible HTTPS requests prompt immediately on the owner desktop. No watcher required."),
		i18n.T("init --prompt requires a secure window and never reads terminal input."),
		i18n.T("macOS/Windows use native secure input. --terminal, SSH and headless sessions skip dialogs."),
		i18n.T("--json only formats output. Use --json --terminal for JSON without native dialogs."),
		i18n.T("Code approval needs a terminal and exact name."),
		i18n.T("approvals watch follows changes in a terminal. watch --popup reviews pending HTTPS tickets once."),
		i18n.T("import --approve validates and confirms once. action test sends nothing. run requires approval."),
		i18n.T("Language follows the system. Override with KEYPER_LANG (en, zh, ja, ko, es, fr)."),
	}, "\n")
}
