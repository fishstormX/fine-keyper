package keyper

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"golang.org/x/term"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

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
	if d.Next == "owner_role_review" || d.Next == "owner_credential_input" {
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
	d.Message = i18n.T("The machine owner must run the following command in a private terminal to review and confirm this request. The agent must not run it.")
	if d.Next == ownerPlaintextConfirmation {
		d.OwnerCommand += " --allow-plaintext"
		d.Message += " " + i18n.T("This grants the Python script access to plaintext. Review the script first.")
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
		return nil, identity.ErrForbidden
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
	if view.OwnerInput {
		return nil, errors.New("Enter the credential in the local dashboard under Pending approvals.")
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
		fmt.Fprint(os.Stderr, i18n.T("New role name (inherits default permissions)")+": ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, identity.ErrInvalidName
		}
		j.Name = strings.TrimSpace(line)
		if !identity.ValidName(j.Name) {
			return nil, identity.ErrInvalidName
		}
	}
	if view.Op == "action.add" || view.Review != nil && view.Review.Type != "http" {
		if err := confirmReview(&j, *view.Review, os.Stdin, os.Stderr); err != nil {
			return nil, err
		}
	} else {
		fmt.Fprint(os.Stderr, i18n.T("Approve this exact operation? [y/N]")+" ")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(line), "y") {
			return nil, errors.New("cancelled")
		}
	}
	j.Updated = view.Snapshot
	return call(j)
}

func (v *Vault) watchApprovals(call reviewCall) (any, error) {
	fmt.Fprintln(os.Stderr, i18n.T("Watching approval requests. Ctrl+C stops the reviewer."))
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
				fmt.Fprintln(os.Stderr, i18n.Error(err.Error()))
			} else if result != nil {
				json.NewEncoder(os.Stdout).Encode(result)
			}
		}
		if err := wait(); err != nil {
			return nil, err
		}
	}
}

// Terminal review follows commits to the local database. A different
// account has no access to the database, so check only the revision there.
func (v *Vault) watchChanges(call reviewCall) (func() error, func(), error) {
	if v.remote {
		current, err := call(Job{Op: "approval.revision"})
		if err != nil {
			return nil, nil, err
		}
		return func() error {
			for {
				time.Sleep(2 * time.Second)
				next, err := call(Job{Op: "approval.revision"})
				if err != nil {
					return err
				}
				if current != next {
					current = next
					return nil
				}
			}
		}, func() {}, nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, nil, err
	}
	if err = w.Add(v.dir); err != nil {
		w.Close()
		return nil, nil, err
	}
	return func() error {
		for {
			select {
			case event, ok := <-w.Events:
				if !ok {
					return errors.New("approval watcher closed")
				}
				if filepath.Base(event.Name) == "vault.db" && event.Has(fsnotify.Write) {
					return nil
				}
			case err, ok := <-w.Errors:
				if !ok {
					return errors.New("approval watcher closed")
				}
				return err
			}
		}
	}, func() { w.Close() }, nil
}
