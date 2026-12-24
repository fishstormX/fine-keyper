package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

type clientOptions struct {
	terminal             bool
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
				return o, nil, invalid
			}
			switch opt {
			case "--role":
				if o.role != "" || !validName.MatchString(v) {
					return o, nil, invalid
				}
				o.role = v
			case "--socket":
				if o.socket != "" {
					return o, nil, invalid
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
		return o, nil, forbidden
	}
	if o.ticket != "" && arg(words, 0) != "run" {
		return o, nil, invalid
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
	// Standalone keyring-backed submissions have no listening dashboard.
	// Start the standard local UI only after a permitted request exists.
	if d, ok := result.(Decision); ok && err == nil && j.Op == "role.request" && d.ReviewURL == "" && !v.remote {
		if _, running := v.running(); !running {
			if ui, startErr := v.dashboard([]string{"start", "--no-open"}, clientOptions{terminal: o.terminal}); startErr == nil {
				d.ReviewURL = ui.(uiStatus).URL + "/#role-request=" + d.Ticket
				d.Message = ""
				result = d
			}
		}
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
	if !validName.MatchString(name) {
		return nil, invalid, true
	}
	if o.owner || !v.remote && v.role == "" && !v.configured() {
		return nil, nil, false
	}
	rights, err := v.permissions()
	if err != nil {
		return nil, err, true
	}
	if rights.Permissions[op] == deny {
		return nil, forbidden, true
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
			if !fieldName.MatchString(field) {
				return nil, invalid, true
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

// Build display instructions locally, never from an RPC-supplied command,
// action name, socket path or user-provided executable path.
func (v *Vault) requestOwnerReview(id string) (Decision, error) {
	if _, err := hex.DecodeString(id); len(id) != 24 || err != nil {
		return Decision{}, stale
	}
	x, err := v.local(Job{Op: "approval.prompt", Ticket: id})
	if err != nil {
		return Decision{}, err
	}
	d, err := decodeAs[Decision](x)
	if err != nil {
		return Decision{}, err
	}
	if d.Ticket != id {
		return Decision{}, stale
	}
	if d.Next == "owner_role_review" {
		return d, nil
	}
	d.OwnerCommand, d.Message = "", ""
	if d.Status != "pending" || d.Prompted || (d.Next != ownerConfirmation && d.Next != ownerPlaintextConfirmation) {
		return d, nil
	}
	bin := "keyper"
	switch strings.ToLower(filepath.Base(os.Args[0])) {
	case "fkeyper", "fkeyper.exe":
		bin = "fkeyper"
	}
	d.OwnerCommand = bin + " approvals approve " + id + " --terminal"
	d.Message = tr("The machine owner must run the following command in a private terminal to review and confirm this request. The agent must not run it.")
	if d.Next == ownerPlaintextConfirmation {
		d.OwnerCommand += " --allow-plaintext"
		d.Message += " " + tr("This grants the Python script access to plaintext. Review the script first.")
	}
	return d, nil
}

func (v *Vault) approvalKeys() ([]byte, error) {
	pw, err := v.input("Vault password", false)
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(pw)
	if err != nil {
		return nil, err
	}
	clear(keys[32:])
	return keys[:32], nil
}

// A keyring unlock cannot prove human presence. Never turn it
// into owner privileges based on a TTY, which a caller could create itself.
func (v *Vault) confirmOnDesktop(id string) (any, error) {
	key, err := v.auto()
	if err != nil {
		return nil, nil
	}
	defer clear(key)
	s, _, err := v.read(key)
	if err != nil {
		return nil, err
	}
	me := localActor("")
	if me.ID == "" || s.Access == nil || s.Access.Users[s.Access.IDs[me.ID]].Reviewer {
		return nil, nil
	}
	t, ok := s.Tickets[id]
	if !ok || s.reviewInfo(t.Info).Mode != askNoPassword {
		return nil, nil
	}
	view, err := s.inspect(t)
	if err != nil {
		return nil, err
	}
	if view.Review == nil || view.Review.Type != "http" {
		return nil, nil
	}
	release := v.claimDialog(id)
	if release == nil {
		return view.RequestInfo, nil
	}
	defer release()
	var result any
	choice, err := v.promptTicket(view, 0, nil, func(j Job) (any, error) {
		result, err = v.useAs(j, key, me, true)
		return result, err
	})
	if choice == "later" {
		return view.RequestInfo, nil
	}
	return result, err
}

func (v *Vault) approvals(args []string) (any, error) {
	op, id := arg(args, 0), arg(args, 1)
	if op == "status" {
		return v.local(Job{Op: "approval.status", Ticket: id})
	}
	if v.role != "" || !slices.Contains([]string{"list", "show", "approve", "reject", "watch"}, op) {
		return nil, forbidden
	}
	call := v.local
	if !v.remote && !has(args, "--reviewer") {
		if op == "approve" && v.dialog != nil {
			if result, err := v.confirmOnDesktop(id); result != nil || err != nil {
				return result, err
			}
		}
		key, err := v.approvalKeys()
		if err != nil {
			return nil, err
		}
		defer clear(key)
		call = func(j Job) (any, error) {
			if j.Op == "approval.approve" && !j.passwordVerified {
				j.passwordVerified = op == "approve" && j.Ticket == id
				if op == "watch" {
					s, _, err := v.read(key)
					if err != nil {
						return nil, err
					}
					if s.reviewInfo(s.Tickets[j.Ticket].Info).Mode == ask {
						proof, e := v.approvalKeys()
						if e != nil {
							return nil, e
						}
						clear(proof)
						j.passwordVerified = true
					}
				}
			}
			return v.useAs(j, key, localActor(""), true)
		}
	}
	switch op {
	case "list":
		return call(Job{Op: "approval.list"})
	case "show":
		return call(Job{Op: "approval.show", Ticket: id})
	case "watch":
		if has(args, "--popup") {
			if v.remote || has(args, "--reviewer") {
				return nil, errors.New("delegated reviewers must use terminal review")
			}
			return v.recoverPrompts(call)
		}
		return v.watchApprovals(call)
	case "reject":
		return call(Job{Op: "approval.reject", Ticket: id})
	default:
		return reviewTicket(call, id, has(args, "--allow-plaintext"))
	}
}

type reviewCall func(Job) (any, error)

func reviewTicket(call reviewCall, id string, allowPlaintext bool) (any, error) {
	data, err := call(Job{Op: "approval.show", Ticket: id})
	if err != nil {
		return nil, err
	}
	view, err := decodeAs[Inspection](data)
	if err != nil {
		return nil, err
	}
	j := Job{Op: "approval.approve", Ticket: id, Name: view.Name, AllowPlaintext: allowPlaintext}
	if view.Review != nil {
		j.Digest = view.Review.Digest
	}
	raw, _ := json.MarshalIndent(view, "", "  ")
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("approval requires an interactive terminal")
	}
	fmt.Fprintln(os.Stderr, string(raw))
	reader := bufio.NewReader(os.Stdin)
	if view.Op == roleAdd {
		fmt.Fprint(os.Stderr, tr("New role name (inherits default permissions)")+": ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, invalid
		}
		j.Name = strings.TrimSpace(line)
		if !validName.MatchString(j.Name) {
			return nil, invalid
		}
	}
	if view.Op == "action.add" || view.Review != nil && view.Review.Type != "http" {
		if err := confirmReview(&j, *view.Review, os.Stdin, os.Stderr); err != nil {
			return nil, err
		}
	} else {
		fmt.Fprint(os.Stderr, tr("Approve this exact operation? [y/N]")+" ")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(line), "y") {
			return nil, errors.New("cancelled")
		}
	}
	j.Updated = view.Snapshot
	return call(j)
}

func (v *Vault) watchApprovals(call reviewCall) (any, error) {
	fmt.Fprintln(os.Stderr, tr("Watching approval requests. Ctrl+C stops the reviewer."))
	wait, close, err := v.watchChanges(call)
	if err != nil {
		return nil, err
	}
	defer close()
	seen := map[string]bool{}
	for {
		data, err := call(Job{Op: "approval.list"})
		if err != nil {
			return nil, err
		}
		list, err := decodeAs[[]RequestInfo](data)
		if err != nil {
			return nil, err
		}
		for _, v := range list {
			if seen[v.ID] {
				continue
			}
			seen[v.ID] = true
			result, err := reviewTicket(call, v.ID, false)
			if err != nil {
				fmt.Fprintln(os.Stderr, localError(err.Error()))
			} else if result != nil {
				json.NewEncoder(os.Stdout).Encode(result)
			}
		}
		if err := wait(); err != nil {
			return nil, err
		}
	}
}
