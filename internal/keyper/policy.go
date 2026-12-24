package keyper

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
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

func (p Policy) check(s *State) error {
	if !identity.ValidName(p.Name) || !identity.ValidName(p.Credential) || !identity.ValidField(p.Field) {
		return identity.ErrInvalidName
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
func (p Policy) matches(a action.Action) bool {
	if p.Disabled || a.Type != "http" || a.Plaintext() || a.Credential != p.Credential || a.Method != p.Method ||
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
		return action.ErrInvalid
	}
	return nil
}
