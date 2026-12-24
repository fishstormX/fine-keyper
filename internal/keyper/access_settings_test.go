package keyper

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/providers"
)

func TestAccessSettingsOwner(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, key: k[:32], browser: "dashboard", ep: endpoint{Token: "cli"}}
	for _, op := range []string{"access.show", "access.apply", "access.preview", "access.reset"} {
		if clientOperation(op) {
			t.Fatal("exposed to peers", op)
		}
		for _, token := range []string{"", "cli"} {
			if _, err := h.api(Job{Op: op, Password: pass}, token); err == nil {
				t.Fatal("not owner", op)
			}
		}
		if _, err := h.api(Job{Op: op, Role: "codex"}, h.browser); !errors.Is(err, identity.ErrForbidden) {
			t.Fatal("role may not edit settings")
		}
	}
	call := func(j Job) accessView {
		t.Helper()
		result, err := h.api(j, h.browser)
		must(t, err)
		return result.(accessView)
	}
	initial := call(Job{Op: "access.show"})
	if initial.Access != nil || initial.Current == "" {
		t.Fatal("expected unconfigured owner")
	}
	spec, err := parseAccess(accessFixture)
	must(t, err)
	spec.IDs = map[string]string{"forged": "self"}
	proposal := Job{Op: "access.preview", Access: spec, Updated: initial.Version}
	preview := call(proposal)
	if preview.Access.IDs[localActor("").ID] != "self" || len(preview.Access.IDs) != 1 || v.configured() {
		t.Fatal("invalid preview")
	}
	proposal.Op = "access.apply"
	proposal.Digest = preview.Version
	if _, err = h.api(proposal, h.browser); err == nil {
		t.Fatal("missing reauthentication")
	}
	proposal.Password = pass
	proposal.ConfirmIncrease = true
	spec.Roles["codex"]["key.use"] = allow
	if _, err = h.api(proposal, h.browser); !errors.Is(err, accessChanged) {
		t.Fatal("preview not bound")
	}
	spec.Roles["codex"]["key.use"] = ask
	must(t, v.change(k[:32], func(s *State) error {
		s.Actions["fromPolicy"] = Binding{Rule: "sample", Approved: "sample"}
		s.Tickets = map[string]Ticket{"pending": {Info: RequestInfo{Status: "pending", Expires: time.Now().Unix() + 900}}}
		return nil
	}))
	updated := call(proposal)
	if !v.configured() || updated.Access == nil || updated.Version != preview.Version {
		t.Fatal("not applied")
	}
	if _, err = h.api(proposal, h.browser); !errors.Is(err, accessChanged) {
		t.Fatal("stale write")
	}
	s, _, err := v.read(k[:32])
	must(t, err)
	if s.Audit[0].Event != "access.apply" || len(s.Tickets) != 0 || s.Actions["fromPolicy"].Approved != "" {
		t.Fatal("must revoke tickets and policy grants")
	}
	result, err := h.api(Job{Op: "permissions", Role: "codex"}, "cli")
	must(t, err)
	r := result.(Rights)
	if r.Permissions["key.delete"] != ask || r.Permissions["key.use"] != ask || r.Permissions["key.read"] != deny {
		t.Fatal("incorrect effective access")
	}
	if _, err = h.api(Job{Op: "permissions"}, "cli"); err == nil {
		t.Fatal("required role bypassed")
	}
	reset := Job{Op: "access.reset", Updated: updated.Version, Password: pass}
	if _, err = h.api(reset, h.browser); err == nil {
		t.Fatal("missing reset confirmation")
	}
	reset.Confirm = "reset"
	reset.ConfirmIncrease = true
	if call(reset).Access != nil || v.configured() {
		t.Fatal("reset failed")
	}
}

func TestDashboardAccessValidation(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, key: k[:32], browser: "ui"}
	for _, a := range []Access{
		{}, {Users: map[string]Account{"self": {Permissions: Grants{"key.read": allow}}}},
		{Users: map[string]Account{"self": {Permissions: Grants{"key.use": "yes"}}}},
		{Users: map[string]Account{"self": {Roles: []string{"unknown"}}}},
		{Users: map[string]Account{"self": {RequireRole: true, Reviewer: true}}},
	} {
		if _, err := h.api(Job{Op: "access.preview", Access: &a, Updated: accessVersion(nil)}, h.browser); err == nil {
			t.Fatal("invalid grant")
		}
	}
}

func TestDashboardPythonParts(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, key: k[:32], browser: "ui", ep: endpoint{Token: "cli"}}
	meta := "name: test\ntype: python\ncredential: managed\ninject: [token]\n"
	code := "def main(*, secrets):\n    return sorted(secrets)\n"
	save := Job{Op: "action.save", Source: meta, Script: &code}
	_, err := h.api(save, h.browser)
	must(t, err)
	s, _, err := v.read(k[:32])
	must(t, err)
	source := s.Actions["test"].Source
	p := splitAction(source)
	if p.Script == nil || *p.Script != code || p.Source != meta || s.Actions["test"].Approved != "" {
		t.Fatal("script and template failed to round-trip")
	}
	if _, err = h.api(Job{Op: "action.parts", Source: source}, "cli"); err == nil {
		t.Fatal("runner accepted editor operation")
	}
	save.Source = source
	if _, err = h.api(save, h.browser); err == nil {
		t.Fatal("ambiguous script")
	}
	p = splitAction(source + "# template note\n")
	if p.Script == nil || *p.Script != code || !strings.Contains(p.Source, "# template note") {
		t.Fatal("lost template comments")
	}
	p = splitAction(providers.Templates()["python"])
	if p.Script == nil || !strings.Contains(*p.Script, "def main") || strings.Contains(p.Source, "script:") {
		t.Fatal("inline template did not split")
	}
}
