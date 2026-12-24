package keyper

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

type Review struct {
	Source  string   `json:"source"`
	Digest  string   `json:"digest"`
	Type    string   `json:"type"`
	Inject  []string `json:"inject"`
	Updated string   `json:"updated"`
	Problem string   `json:"problem,omitempty"`
}

func (s *State) validate(a action.Action) error {
	c, ok := s.Items[a.Credential]
	if !ok || c.Mode != "managed" || c.Disabled {
		return errors.New("bind an enabled managed credential first")
	}
	return a.ValidateFields(c.Fields)
}

func (s *State) review(name, source string) (Review, error) {
	a, err := action.Parse(source)
	if err != nil || a.Name != name {
		return Review{}, action.ErrInvalid
	}
	r := Review{Source: source, Type: a.Type, Inject: a.Inject, Updated: s.Items[a.Credential].Updated}
	if err = s.validate(a); err == nil {
		r.Digest, err = action.Fingerprint(a, source)
	}
	if err != nil {
		r.Problem = err.Error()
	}
	return r, err
}

// Keep policy grants distinguishable from legacy bare digests even if an
// older client drops the rule metadata when rewriting the catalog.
func policyGrant(rule, digest string) string { return "policy:" + rule + ":" + digest }

func (b Binding) digest() string {
	if b.Rule == "" {
		return b.Approved
	}
	return strings.TrimPrefix(b.Approved, policyGrant(b.Rule, ""))
}

func (s *State) approved(name string, b Binding) bool {
	if b.Approved == "" {
		return false
	}
	a, err := action.Parse(b.Source)
	return err == nil && s.matchesApproval(name, b, a)
}

// Verify the current binding and policy against the exact parsed snapshot.
// Never cache this result across a review or a vault transaction.
func (s *State) matchesApproval(name string, b Binding, a action.Action) bool {
	if b.Approved == "" || a.Name != name || s.validate(a) != nil {
		return false
	}
	if b.Rule != "" {
		p, ok := s.Policies[b.Rule]
		if !ok || p.Name != b.Rule || !p.matches(a) || !strings.HasPrefix(b.Approved, policyGrant(b.Rule, "")) {
			return false
		}
	}
	fp, err := action.Fingerprint(a, b.Source)
	return err == nil && fp == b.digest()
}

func (s *State) approve(j Job) error {
	b, ok := s.Actions[j.Name]
	if !ok {
		return action.ErrInvalid
	}
	r, err := s.review(j.Name, b.Source)
	if err != nil {
		return err
	}
	if r.Digest != j.Digest || r.Updated != j.Updated {
		return errors.New("action or credential changed; review again")
	}
	if (r.Type != "http" || len(r.Inject) > 0) && j.Confirm != j.Name {
		return errors.New("type the exact action name to approve code")
	}
	if len(r.Inject) > 0 && !j.AllowPlaintext {
		return errors.New("explicit approval required for plaintext Python access")
	}
	b.Approved, b.Rule, b.Requested = r.Digest, "", false
	s.Actions[j.Name] = b
	s.auditAction("action.approved.manual", j.Name, "", r.Digest)
	return nil
}

type Decision struct {
	Opened       bool   `json:"opened,omitempty"`
	ReviewURL    string `json:"reviewUrl,omitempty"`
	CreatedRole  string `json:"createdRole,omitempty"`
	Next         string `json:"next,omitempty"`
	OwnerCommand string `json:"ownerCommand,omitempty"`
	Message      string `json:"message,omitempty"`
	Prompted     bool   `json:"prompted,omitempty"`
	Ticket       string `json:"ticket,omitempty"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	Rule         string `json:"rule,omitempty"`
	Digest       string `json:"digest"`
}

func pending(a action.Action, source string) Decision {
	return Decision{Name: a.Name, Status: "pending", Digest: sourceDigest(source)}
}

func (s *State) request(a action.Action, source string, match bool) (Decision, error) {
	d := pending(a, source)
	if old, ok := s.Actions[a.Name]; ok {
		if old.Source != source {
			return d, fmt.Errorf("action %s already exists; choose another name", a.Name)
		}
		if s.matchesApproval(a.Name, old, a) {
			d.Status, d.Rule, d.Digest = "approved", old.Rule, old.digest()
		}
		return d, nil
	}
	b := Binding{Source: source, Requested: true}
	event := "action.request.pending"
	if match && a.BuiltinHTTP() && s.validate(a) == nil {
		for _, p := range s.Policies {
			if p.matches(a) && (d.Rule == "" || p.Name < d.Rule) {
				d.Rule = p.Name
			}
		}
		if d.Rule != "" {
			fp, err := action.Fingerprint(a, source)
			if err != nil {
				return d, err
			}
			b.Approved, b.Rule, b.Requested = policyGrant(d.Rule, fp), d.Rule, false
			d.Digest, d.Status = fp, "approved"
			event = "action.approved.policy"
		}
	}
	s.Actions[a.Name] = b
	s.auditAction(event, a.Name, d.Rule, d.Digest)
	return d, nil
}

func (s *State) proposal(a Actor, r Rights, src string) (Decision, error) {
	x, err := action.Parse(src)
	if err != nil {
		return Decision{}, err
	}
	mode := r.Permissions["action.add"]
	if mode == deny {
		return Decision{}, identity.ErrForbidden
	}
	_, exists := s.Actions[x.Name]
	d, err := s.request(x, src, !r.Configured || mode == allow)
	if err != nil {
		return d, err
	}
	if !exists {
		s.attribute(RequestInfo{Actor: a, Op: "action.add"}, "")
	}
	if d.Status == "pending" && s.Actions[x.Name].Requested {
		info, err := s.queue(a, "action.add", Job{Name: x.Name})
		if err != nil {
			return d, err
		}
		if info.Actor == a {
			d.Ticket = info.ID
		}
	}
	return d, nil
}
