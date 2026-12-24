package keyper

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

type Job struct {
	ConfirmIncrease bool    `json:"confirmIncrease,omitempty"`
	RoleGrants      Grants  `json:"roleGrants,omitempty"`
	Verify          *bool   `json:"verify,omitempty"`
	Access          *Access `json:"access,omitempty"`
	Script          *string `json:"script,omitempty"`
	NoPopup         bool    `json:"noPopup,omitempty"`
	PromptSeconds   int     `json:"promptSeconds,omitempty"`
	CheckSource     bool    `json:"checkSource,omitempty"`
	verify          func() bool
	// Set in-process only, after authenticating the owner for this decision.
	passwordVerified bool
	browserInput     bool

	Role   string `json:"role,omitempty"`
	Ticket string `json:"ticket,omitempty"`

	Policy         Policy            `json:"-"`
	Previous       Binding           `json:"-"`
	Updated        string            `json:"updated,omitempty"`
	Confirm        string            `json:"confirm,omitempty"`
	Op             string            `json:"op"`
	Name           string            `json:"name"`
	Item           Credential        `json:"item"`
	Values         map[string]string `json:"values"`
	Source         string            `json:"source"`
	Digest         string            `json:"digest"`
	Password       string            `json:"password,omitempty"`
	AllowPlaintext bool              `json:"allowPlaintext,omitempty"`
}

func (v *Vault) admin(j Job, keys []byte) (any, error) {
	var result any = map[string]bool{"ok": true}
	err := v.change(keys[:32], func(s *State) error {
		switch j.Op {
		case "add", "update":
			return s.put(j.Item, j.Values, keys, j.Op == "update")
		case "get":
			m, err := s.fields(j.Name, "manual", keys[32:])
			if err != nil {
				return err
			}
			result = m
		case "group":
			if err := s.group(j.Name); err != nil {
				return err
			}
		case "delete", "enable", "disable":
			return s.changeCredential(j.Op, j.Name)
		case "action.save", "action.approve", "action.import", "action.disable", "action.delete":
			return s.action(j)
		case "policy.add", "policy.disable":
			return s.policy(j)
		default:
			return errors.New("unsupported operation")
		}
		s.record(j.Op, j.Name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (v *Vault) use(j Job, key []byte) (any, error) {
	return v.useAs(j, key, localActor(j.Role), false)
}

func clientOperation(op string) bool {
	switch op {
	case "ready", "list", "roles", "role.request", "credential.setup", "permissions", "approval.prompt", "run", "action.request", "action.disable", "action.delete", "key.add", "key.update", "key.delete", "key.disable", "key.enable", "approval.revision", "approval.list", "approval.show", "approval.approve", "approval.reject", "approval.status":
		return true
	}
	return false
}

func (v *Vault) useAs(j Job, key []byte, a Actor, owner bool) (any, error) {
	if v.isLocked() || len(key) != 32 {
		return nil, locked
	}
	if j.Op == "ready" {
		return true, nil
	}
	if j.Op == "roles" {
		s, _, err := v.read(key)
		if err != nil {
			return nil, err
		}
		return s.namedRoles(a)
	}
	if j.Op == "approval.prompt" {
		// A request to reopen a ticket conveys no reviewer authority.
		// Ignore client-supplied decisions, payloads and confirmation fields.
		s, _, err := v.read(key)
		if err != nil {
			return nil, err
		}
		if _, err = s.rights(a); err != nil {
			return nil, err
		}
		t, ok := s.Tickets[j.Ticket]
		if !ok || t.Info.Actor != a || !t.Info.pendingAt(time.Now().Unix()) {
			return nil, stale
		}
		if t.Info.OwnerInput {
			return setupPages["credential.setup"].decision(t.Info, v.reviewBase), nil
		}
		if t.Info.Op == roleAdd {
			return setupPages["role.request"].decision(t.Info, v.reviewBase), nil
		}
		d := Decision{Status: "pending", Ticket: t.Info.ID, Name: t.Info.Name, Digest: t.Info.Snapshot}
		return v.promptSubmitted(Job{Op: "approval.prompt", NoPopup: j.NoPopup}, key, a, d)
	}
	if err := v.drain(key); err != nil {
		return nil, err
	}
	switch j.Op {
	case "permissions", "list", "review", "approval.revision", "approval.list", "approval.show", "approval.status":
		s, rev, err := v.read(key)
		if err != nil {
			return nil, err
		}
		r, err := s.rights(a)
		if err != nil && !owner {
			return nil, err
		}
		switch j.Op {
		case "approval.revision":
			if !r.Reviewer && !owner {
				return nil, identity.ErrForbidden
			}
			return rev, nil
		case "permissions":
			return r, nil
		case "list":
			c := s.catalog(v.system)
			if owner {
				c.UIVerify = s.UIVerify
				c.Details = make(map[string]actionDetails, len(c.Actions))
				for name, b := range c.Actions {
					c.Details[name] = describeAction(b.Source)
				}
				c.Requests = append(s.activeRequests(time.Now().Unix()), s.Expired...)
				c.Accounts = map[string]string{}
				for _, request := range c.Requests {
					id := request.Actor.ID
					if _, ok := c.Accounts[id]; !ok {
						c.Accounts[id] = identity.AccountName(id)
					}
				}
			}
			if r.Configured && !owner && !r.Reviewer {
				c.Policies = nil
				c.Audit = nil
			}
			return c, nil
		case "review":
			if !owner {
				return nil, identity.ErrForbidden
			}
			b, ok := s.Actions[j.Name]
			if !ok {
				return nil, action.ErrInvalid
			}
			review, err := s.review(j.Name, b.Source)
			if review.Source == "" {
				return nil, err
			}
			return review, nil
		default:
			return s.approvalRead(j, a, owner || r.Reviewer)
		}
	}
	if !clientOperation(j.Op) {
		return nil, identity.ErrForbidden
	}
	return v.perform(j, key, a, owner)
}

func (s *State) applyOperation(op string, j Job, key []byte) error {
	if op == "action.delete" || op == "action.disable" {
		return s.action(Job{Op: op, Name: j.Name})
	}
	if op == "key.add" || op == "key.update" {
		return s.put(j.Item, j.Values, key, op == "key.update")
	}
	if op != "key.delete" && op != "key.enable" && op != "key.disable" {
		return identity.ErrForbidden
	}
	return s.changeCredential(strings.TrimPrefix(op, "key."), j.Name)
}

func (v *Vault) perform(j Job, key []byte, a Actor, owner bool) (any, error) {
	var result any
	var execution *State
	err := v.change(key, func(s *State) error {
		execution = nil
		result = nil
		rights, err := s.rights(a)
		if owner && strings.HasPrefix(j.Op, "approval.") {
			rights.Reviewer = true
		} else if err != nil {
			return err
		}
		switch j.Op {
		case "approval.approve", "approval.reject":
			if !rights.Reviewer {
				return identity.ErrForbidden
			}
			result, err = s.decide(j, a.ID, owner, key)
			return err
		case "credential.setup", "role.request":
			info, e := s.queueSetup(a, rights.Permissions, j)
			if e != nil {
				return e
			}
			result = setupPages[j.Op].decision(info, v.reviewBase)
			return nil
		case "action.request":
			result, err = s.proposal(a, rights, j.Source)
			return err
		}
		op := j.Op
		if op == "run" {
			op = "key.use"
		}
		if !slices.Contains(operations, op) || op == "action.add" || op == roleAdd || !identity.ValidName(j.Name) {
			return identity.ErrForbidden
		}
		mode := rights.Permissions[op]
		if mode != allow && !needsReview(mode) {
			return fmt.Errorf("%w: %s", identity.ErrForbidden, op)
		}
		if op == "key.add" || op == "key.update" {
			j.Item.Disabled = op == "key.update" && s.Items[j.Name].Disabled
			if j.Item.Mode != "managed" || j.Item.Name != j.Name || len(j.Values) == 0 {
				return identity.ErrForbidden
			}
			for k, v := range j.Values {
				if !identity.ValidField(k) || v == "" {
					return action.ErrInput
				}
			}
		}
		if j.Ticket == "" && needsReview(mode) {
			info, err := s.queue(a, op, Job{Name: j.Name, Item: j.Item, Values: j.Values})
			if err != nil {
				return err
			}
			result = Decision{Status: info.Status, Name: info.Name, Ticket: info.ID, Digest: info.Snapshot}
			return nil
		}
		fp, err := s.snapshot(op, j.Name, j)
		if err != nil {
			return err
		}
		if j.Ticket != "" {
			if op != "key.use" || !needsReview(mode) {
				return stale
			}
			if err = s.consume(a, j, fp); err != nil {
				return err
			}
		}
		if op == "key.use" {
			execution = s
			return nil
		}
		if err = s.applyOperation(op, j, key); err != nil {
			return err
		}
		s.trace("access.allowed", RequestInfo{Actor: a, Name: j.Name, Op: op, Snapshot: fp}, "")
		result = map[string]bool{"ok": true}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if execution != nil {
		return v.execute(key, j.Name, j.Values, *execution, a)
	}
	if d, ok := result.(Decision); ok && d.Status == "pending" && d.Ticket != "" && !j.NoPopup && v.dialog != nil && (j.Op == "action.request" || j.Op == "run") {
		return v.promptSubmitted(j, key, a, d)
	}
	return result, nil
}
