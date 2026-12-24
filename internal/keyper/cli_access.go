package keyper

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

type clientOptions struct {
	terminal             bool
	noOpen               bool
	owner                bool
	role, socket, ticket string
	wait                 time.Duration
}

func options(args []string) (clientOptions, []string, error) {
	var o clientOptions
	var words []string
	for i := 0; i < len(args); i++ {
		opt := args[i]
		switch opt {
		case "--role", "--socket", "--ticket", "--timeout":
			i++
			v := arg(args, i)
			if v == "" || strings.HasPrefix(v, "--") {
				return o, nil, identity.ErrInvalidName
			}
			switch opt {
			case "--role":
				if o.role != "" || !identity.ValidName(v) {
					return o, nil, identity.ErrInvalidName
				}
				o.role = v
			case "--socket":
				if o.socket != "" {
					return o, nil, identity.ErrInvalidName
				}
				o.socket = v
			case "--ticket":
				o.ticket = v
			case "--timeout":
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 900 {
					return o, nil, errors.New("timeout must be 1–900 seconds")
				}
				o.wait = time.Duration(n) * time.Second
			}
		case "--json":
			continue // Output formatting is handled by main.
		case "--terminal":
			o.terminal = true
		case "--owner":
			o.owner = true
		case "--wait":
			if o.wait == 0 {
				o.wait = 300 * time.Second
			}
		default:
			words = append(words, opt)
		}
	}
	if o.owner && (o.role != "" || o.socket != "" || o.wait != 0 || !slices.Contains([]string{"add", "update", "delete", "enable", "disable", "audit", "action"}, arg(words, 0)) || arg(words, 0) == "action" && !slices.Contains([]string{"delete", "disable"}, arg(words, 1))) {
		return o, nil, identity.ErrForbidden
	}
	if o.ticket != "" && arg(words, 0) != "run" {
		return o, nil, identity.ErrInvalidName
	}
	return o, words, nil
}

func decodeAs[T any](v any) (T, error) {
	if x, ok := v.(T); ok {
		return x, nil
	}
	var result T
	raw, err := json.Marshal(v)
	if err != nil {
		return result, err
	}
	err = json.Unmarshal(raw, &result)
	return result, err
}

func (v *Vault) permissions() (Rights, error) {
	x, err := v.local(Job{Op: "permissions"})
	if err != nil {
		return Rights{}, err
	}
	return decodeAs[Rights](x)
}

func (v *Vault) dispatchCLI(j Job, o clientOptions) (any, error) {
	j.Ticket = o.ticket
	end := time.Now().Add(o.wait)
	if o.wait > 0 {
		j.PromptSeconds = int(o.wait / time.Second)
	}
	result, err := v.local(j)
	if err == nil && !v.remote && (j.Op == "role.setup" || j.Op == "role.request" || j.Op == "credential.setup") {
		result, err = v.presentSetup(j.Op, result, o, native.OpenPage)
	}
	if err != nil || o.wait == 0 || j.Ticket != "" {
		return result, err
	}
	pending, err := decodeAs[Decision](result)
	if err != nil || pending.Status != "pending" || pending.Ticket == "" || pending.Prompted {
		return result, nil
	}
	if !time.Now().Before(end) {
		return pending, nil
	}
	time.Sleep(min(time.Second, time.Until(end)))
	status, err := v.waitForStatus(pending.Ticket, end)
	if err != nil {
		return nil, err
	}
	if status.Status == "pending" {
		return pending, nil
	}
	if status.Status == "approved" && j.Op == "run" {
		j.Ticket = pending.Ticket
		return v.local(j)
	}
	if status.Status == "rejected" {
		return nil, declined(pending.Ticket)
	}
	pending.Status = status.Status
	pending.CreatedRole = status.CreatedRole
	pending.Next, pending.Message, pending.ReviewURL = "", "", ""
	return pending, nil
}

// Waiting on an existing ID never submits a request or spends a grant.
func (v *Vault) waitForStatus(id string, end time.Time) (RequestInfo, error) {
	for {
		data, err := v.local(Job{Op: "approval.status", Ticket: id})
		if err != nil {
			return RequestInfo{}, err
		}
		status, err := decodeAs[RequestInfo](data)
		if err != nil || status.Status != "pending" || !time.Now().Before(end) {
			return status, err
		}
		time.Sleep(min(time.Second, time.Until(end)))
	}
}

// Return false only for the original, owner-authenticated management path.
func (v *Vault) delegated(a []string, o clientOptions) (any, error, bool) {
	op, name := arg(a, 0), arg(a, 1)
	if op == "action" {
		if name != "delete" && name != "disable" {
			return nil, nil, false
		}
		op, name = "action."+name, arg(a, 2)
	} else {
		if !slices.Contains([]string{"add", "update", "disable", "enable", "delete"}, op) {
			return nil, nil, false
		}
		op = "key." + op
	}
	if !identity.ValidName(name) {
		return nil, identity.ErrInvalidName, true
	}
	if o.owner || !v.remote && v.role == "" && !v.configured() {
		return nil, nil, false
	}
	rights, err := v.permissions()
	if err != nil {
		return nil, err, true
	}
	if rights.Permissions[op] == deny {
		return nil, identity.ErrForbidden, true
	}
	j := Job{Op: op, Name: name}
	if op == "key.add" || op == "key.update" {
		c := Credential{Name: name, Mode: "managed", Group: "default", Fields: []string{"token"}}
		if op == "key.update" {
			data, err := catalog(v)
			if err != nil {
				return nil, err, true
			}
			for _, item := range data.Items {
				if item.Name == name {
					c = item
				}
			}
		}
		if c.Mode != "managed" || flag(a, "mode", "managed") != "managed" {
			return nil, errors.New("manual credentials require owner management"), true
		}
		c.Group = flag(a, "group", c.Group)
		c.Description = flag(a, "description", c.Description)
		if tags := flag(a, "tags", ""); tags != "" {
			c.Tags = strings.Split(tags, ",")
		}
		j.Item = c
		j.Values = map[string]string{}
		for _, field := range strings.Split(flag(a, "fields", strings.Join(c.Fields, ",")), ",") {
			if !identity.ValidField(field) {
				return nil, identity.ErrInvalidName, true
			}
			value, err := v.input(field, false)
			if err != nil {
				return nil, err, true
			}
			j.Values[field] = value
		}
	}
	result, err := v.dispatchCLI(j, o)
	return result, err, true
}

func (v *Vault) configure(args []string) (any, error) {
	var c *Access
	var err error
	switch arg(args, 0) {
	case "apply":
		if len(args) != 2 {
			return nil, errors.New("use access apply FILE.yaml")
		}
		source, err := readAction(args[1])
		if err != nil {
			return nil, err
		}
		c, err = parseAccess(source)
		if err != nil {
			return nil, err
		}
	case "show", "reset":
		if len(args) != 1 {
			return nil, identity.ErrInvalidName
		}
	default:
		return nil, errors.New("use access apply FILE.yaml, show or reset")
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
	if args[0] == "show" {
		s, _, err := v.read(keys[:32])
		if err != nil {
			return nil, err
		}
		return map[string]any{"access": s.Access}, nil
	}
	if c != nil {
		raw, _ := yaml.Marshal(c)
		fmt.Fprintln(os.Stderr, string(raw))
	}
	fmt.Fprintln(os.Stderr, i18n.T("This replaces access settings and cancels outstanding requests."))
	answer, err := secret(fmt.Sprintf(i18n.T("Type %s to confirm"), args[0]))
	if err != nil || answer != args[0] {
		return nil, errors.New("cancelled")
	}
	return nil, v.change(keys[:32], func(s *State) error {
		s.replaceAccess(c)
		return nil
	})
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
	if !identity.ValidName(name) {
		return nil, identity.ErrInvalidName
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
			return nil, action.ErrInvalid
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
		fmt.Fprintf(os.Stderr, "%s\n%s\n%s: ", i18n.T("Auto-approve matching HTTPS requests. An omitted path grants ALL paths."), data, i18n.T("Type the rule name to enable"))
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
