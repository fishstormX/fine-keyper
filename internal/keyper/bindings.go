package keyper

import (
	"context"
	"errors"
	"time"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

func (s *State) action(j Job) error {
	b, ok := s.Actions[j.Name]
	switch j.Op {
	case "action.save", "action.import":
		a, err := action.Parse(j.Source)
		if err != nil {
			return err
		}
		if a.Name != j.Name {
			return action.ErrInvalid
		}
		if j.Op == "action.import" && b != j.Previous {
			return errors.New("action changed during review; nothing imported")
		}
		s.cancelProposals(j.Name)
		s.Actions[j.Name] = Binding{Source: j.Source}
		s.record("action.save", j.Name)
		if j.Op == "action.import" {
			return s.approve(j)
		}
		return nil
	case "action.approve":
		if !b.Requested {
			return s.approve(j)
		}
		// Resolving a proposal by name must obey the same expiry and
		// revision checks as deciding its ticket directly.
		now := time.Now().Unix()
		for _, t := range s.Tickets {
			i := t.Info
			if i.Op != "action.add" || i.Name != j.Name || !i.pendingAt(now) {
				continue
			}
			fp, err := s.snapshot(i.Op, i.Name, t.Payload)
			if err != nil || fp != i.Snapshot {
				continue
			}
			rights, err := s.rights(i.Actor)
			if err != nil || rights.Permissions[i.Op] == deny {
				return identity.ErrForbidden
			}
			if rights.Permissions[i.Op] == ask && !j.passwordVerified {
				return passwordRequired
			}
			if err = s.approve(j); err != nil {
				return err
			}
			s.finish(t, "approved", "owner")
			return nil
		}
		return stale
	case "action.disable":
		if !ok {
			return action.ErrInvalid
		}
		b.Approved, b.Rule, b.Requested = "", "", false
		s.Actions[j.Name] = b
	case "action.delete":
		if !ok {
			return action.ErrInvalid
		}
		delete(s.Actions, j.Name)
	default:
		return action.ErrInvalid
	}
	s.cancelProposals(j.Name)
	s.record(j.Op, j.Name)
	return nil
}

func (v *Vault) execute(key []byte, name string, inputs map[string]string, s State, actor Actor) (any, error) {
	if v.isLocked() {
		return nil, locked
	}
	b, ok := s.Actions[name]
	if !ok || b.Approved == "" {
		return nil, errors.New("action not approved")
	}
	a, err := action.Parse(b.Source)
	if err != nil || !s.matchesApproval(name, b, a) {
		return nil, errors.New("action or authorization changed; approve again")
	}
	fields, err := s.fields(a.Credential, "managed", key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := a.Run(ctx, fields, inputs)
	status := "run.ok"
	if err != nil {
		status = "run.failed"
		out = nil
	}
	logErr := v.change(key, func(s *State) error {
		s.record(status, name)
		s.attribute(RequestInfo{Actor: actor}, "")
		return nil
	})
	if err == nil && logErr != nil {
		return nil, errors.New("action completed but audit failed; do not repeat blindly")
	}
	return out, err
}
