package keyper

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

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
		case "credential.setup":
			mode := rights.Permissions["key.add"]
			if (mode != allow && !needsReview(mode)) || j.Values != nil || j.Ticket != "" {
				return identity.ErrForbidden
			}
			proposal, e := credentialSetup(j.Name, j.Item.Fields)
			if e != nil {
				return e
			}
			info, e := s.queue(a, "key.add", proposal)
			if e != nil {
				return e
			}
			result = v.credentialDecision(info)
			return nil
		case "role.request":
			if rights.Permissions[roleAdd] != ask || j.Name != "" || j.RoleGrants != nil || j.Access != nil || j.Ticket != "" {
				return identity.ErrForbidden
			}
			info, e := s.queue(a, roleAdd, Job{})
			if e != nil {
				return e
			}
			result = v.roleDecision(info)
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
			if op == "key.update" {
				j.Item.Disabled = s.Items[j.Name].Disabled
			} else {
				j.Item.Disabled = false
			}
			if j.Item.Mode != "managed" || j.Item.Name != j.Name || len(j.Values) == 0 {
				return identity.ErrForbidden
			}
			for k, v := range j.Values {
				if !identity.ValidField(k) || v == "" {
					return action.ErrInput
				}
			}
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
		} else if needsReview(mode) {
			info, err := s.queue(a, op, Job{Name: j.Name, Item: j.Item, Values: j.Values})
			if err != nil {
				return err
			}
			result = Decision{Status: "pending", Name: j.Name, Ticket: info.ID, Digest: fp}
			return nil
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
