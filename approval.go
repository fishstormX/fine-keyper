package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type Policy struct {
	Name       string `json:"name"`
	Credential string `json:"credential"`
	Host       string `json:"host"`
	Method     string `json:"method"`
	Path       string `json:"path,omitempty"`
	Field      string `json:"field"`
	Header     string `json:"header"`
	Disabled   bool   `json:"disabled"`
}

type Review struct {
	Source  string   `json:"source"`
	Digest  string   `json:"digest"`
	Type    string   `json:"type"`
	Inject  []string `json:"inject"`
	Updated string   `json:"updated"`
	Problem string   `json:"problem,omitempty"`
}

func (a Action) plaintext() bool { return a.Type == "command" || len(a.Inject) > 0 }

// Exercise the actual renderer with placeholders. No secret is decrypted,
// no script is started and no request leaves the process during validation.
func (s *State) validate(a Action) error {
	c, ok := s.Items[a.Credential]
	if !ok || c.Mode != "managed" || c.Disabled {
		return errors.New("bind an enabled managed credential first")
	}
	for _, field := range a.Inject {
		if !slices.Contains(c.Fields, field) {
			return errors.New("injected field missing from credential")
		}
	}
	if len(a.Inject) > 0 {
		return nil
	}
	r := render{fields: map[string]string{}, inputs: map[string]string{}}
	for _, f := range c.Fields {
		r.fields[f] = "value"
	}
	if a.Type == "command" {
		r.expand(a.Stdin, false)
		return r.err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return errAction
	}
	for _, m := range token.FindAllStringSubmatch(string(raw), -1) {
		if m[1] == "input" {
			r.inputs[m[2]] = "value"
		}
	}
	_, err = r.request(context.Background(), a)
	return err
}

func (s *State) review(name, source string) (Review, error) {
	a, err := parse(source)
	if err != nil || a.Name != name {
		return Review{}, errAction
	}
	r := Review{Source: source, Type: a.Type, Inject: a.Inject, Updated: s.Items[a.Credential].Updated}
	if err = s.validate(a); err == nil {
		r.Digest, err = fingerprint(a, source)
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
	a, err := parse(b.Source)
	if err != nil || a.Name != name || s.validate(a) != nil {
		return false
	}
	if b.Rule != "" {
		p, ok := s.Policies[b.Rule]
		if !ok || p.Name != b.Rule || !p.matches(a) || !strings.HasPrefix(b.Approved, policyGrant(b.Rule, "")) {
			return false
		}
	}
	fp, err := fingerprint(a, b.Source)
	return err == nil && fp == b.digest()
}

func (s *State) approve(j Job) error {
	b, ok := s.Actions[j.Name]
	if !ok {
		return errAction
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

func (p Policy) check(s *State) error {
	if !validName.MatchString(p.Name) || !validName.MatchString(p.Credential) || !fieldName.MatchString(p.Field) {
		return invalid
	}
	u, err := url.Parse("https://" + p.Host)
	if err != nil || u.Host != p.Host || u.Hostname() == "" || strings.ContainsAny(p.Host, "*{}%\\/?#@") || strings.HasSuffix(p.Host, ":") {
		return errors.New("supply an exact HTTPS host, optionally with port")
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return errors.New("invalid port")
		}
	}
	if net.ParseIP(u.Hostname()) == nil {
		for _, r := range u.Hostname() {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
				return errors.New("use an ASCII hostname")
			}
		}
	}
	if p.Path != "" && (!strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?%#{}*\\\r\n")) {
		return errors.New("use an exact URL path")
	}
	switch p.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return errors.New("specify an exact HTTP method")
	}
	switch p.Header {
	case "authorization", "private-token", "x-api-key":
	default:
		return errors.New("choose Authorization (Bearer), PRIVATE-TOKEN or X-API-Key")
	}
	c, ok := s.Items[p.Credential]
	if !ok || c.Mode != "managed" || c.Disabled || !slices.Contains(c.Fields, p.Field) {
		return errors.New("expected an enabled managed credential with the selected field")
	}
	return nil
}

// Only Keyper's built-in HTTP transport is eligible. Even a Python script
// without inject can run arbitrary code under the owner's OS identity.
func (p Policy) matches(a Action) bool {
	if p.Disabled || a.Type != "http" || a.plaintext() || a.Credential != p.Credential || a.Method != p.Method ||
		a.Sign != nil || a.Basic != nil || a.Program != "" || a.Args != nil || a.Env != nil || a.Stdin != "" {
		return false
	}
	u, err := url.Parse(a.URL)
	if err != nil || len(u.Host) != len(p.Host) || !strings.EqualFold(u.Host, p.Host) || (p.Path != "" && (u.Path != p.Path || u.RawPath != "")) {
		return false
	}
	expected := "{{secret." + p.Field + "}}"
	if p.Header == "authorization" {
		expected = "Bearer " + expected
	}
	found := false
	for k, v := range a.Headers {
		switch strings.ToLower(k) {
		case p.Header:
			if found || v != expected {
				return false
			}
			found = true
		case "accept", "content-type", "user-agent":
		default:
			return false
		}
	}
	// Count references in decoded template data, including nested JSON and
	// YAML aliases/escapes. Do not allow a second transport for the field.
	raw, err := json.Marshal(a)
	return found && err == nil && strings.Count(string(raw), "{{secret.") == 1
}

func (s *State) policy(j Job) error {
	switch j.Op {
	case "policy.add":
		p := j.Policy
		if err := p.check(s); err != nil {
			return err
		}
		if _, ok := s.Policies[p.Name]; ok {
			return errors.New("rule name already used; choose a new name")
		}
		if s.Policies == nil {
			s.Policies = map[string]Policy{}
		}
		s.Policies[p.Name] = p
		s.record(j.Op, p.Name)
	case "policy.disable":
		p, ok := s.Policies[j.Name]
		if !ok {
			return errors.New("unknown rule")
		}
		p.Disabled = true
		s.Policies[j.Name] = p
		for n, b := range s.Actions {
			if b.Rule == j.Name {
				b.Approved, b.Rule = "", ""
				s.Actions[n] = b
			}
		}
		s.record(j.Op, j.Name)
	default:
		return errAction
	}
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

func pending(a Action, source string) Decision {
	hash := sha256.Sum256([]byte(source))
	return Decision{Name: a.Name, Status: "pending", Digest: hex.EncodeToString(hash[:])}
}

func (s *State) request(a Action, source string, match bool) (Decision, error) {
	d := pending(a, source)
	if old, ok := s.Actions[a.Name]; ok {
		if old.Source != source {
			return d, fmt.Errorf("action %s already exists; choose another name", a.Name)
		}
		if s.approved(a.Name, old) {
			d.Status, d.Rule, d.Digest = "approved", old.Rule, old.digest()
		}
		return d, nil
	}
	b := Binding{Source: source, Requested: true}
	event := "action.request.pending"
	if match && a.Type == "http" && s.validate(a) == nil {
		for _, p := range s.Policies {
			if p.matches(a) && (d.Rule == "" || p.Name < d.Rule) {
				d.Rule = p.Name
			}
		}
		if d.Rule != "" {
			fp, err := fingerprint(a, source)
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
