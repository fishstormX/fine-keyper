package keyper

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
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

func enablePasswordlessReview(t *testing.T, v *Vault, key []byte) {
	t.Helper()
	must(t, v.change(key, func(s *State) error {
		for _, g := range []Grants{s.Access.Users["self"].Permissions, s.Access.Roles["codex"]} {
			for op, mode := range g {
				if mode == ask {
					g[op] = askNoPassword
				}
			}
		}
		return nil
	}))
}

func TestReviewModes(t *testing.T) {
	levels := []string{deny, ask, askNoPassword, allow}
	for i, m := range levels {
		for j, n := range levels {
			if stricterMode(m, n) != levels[min(i, j)] {
				t.Fatal(m, n)
			}
		}
	}
	v, k := setup(t)
	cfg, err := parseAccess("default: {key.delete: ask, action.add: ask, key.disable: ask_no_password, key.enable: allow}\nroles:\n  codex: {key.delete: ask, action.add: ask, key.disable: ask_no_password, key.enable: allow}\n")
	must(t, err)
	must(t, v.change(k[:32], func(s *State) error { s.Access = cfg; return nil }))
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	owner, err := h.unlock(pass)
	must(t, err)
	request := func(j Job, mode string) (Job, Inspection) {
		t.Helper()
		j.NoPopup = true
		j.Role = "codex"
		x, err := h.api(j, "cli")
		must(t, err)
		id := x.(Decision).Ticket
		data, err := h.api(Job{Op: "approval.show", Ticket: id}, owner)
		must(t, err)
		view := data.(Inspection)
		if view.Mode != mode {
			t.Fatal("missing approval mode", view.Mode)
		}
		approval := Job{Op: "approval.approve", Ticket: id, Updated: view.Snapshot}
		if view.Review != nil {
			approval.Digest = view.Review.Digest
		}
		return approval, view
	}
	a, view := request(Job{Op: "action.request", Source: demoSource("verify", "https://example.invalid")}, ask)
	if _, err = h.api(Job{Op: "action.approve", Name: view.Name, Updated: view.Review.Updated, Digest: view.Review.Digest}, owner); !errors.Is(err, passwordRequired) {
		t.Fatal("name-based approval bypass", err)
	}
	must(t, json.Unmarshal([]byte(`{"passwordVerified":true}`), &a))
	if _, err = h.api(a, owner); !errors.Is(err, passwordRequired) {
		t.Fatal("forged approval", err)
	}
	a.Password = "wrong"
	if _, err = h.api(a, owner); err == nil {
		t.Fatal("wrong password")
	}
	a.Password = pass
	if _, err = h.api(a, "cli"); err == nil {
		t.Fatal("agent self approval")
	}
	_, err = h.api(a, owner)
	must(t, err)
	if _, err = h.api(a, owner); !errors.Is(err, stale) {
		t.Fatal("replay")
	}
	on := true
	_, err = h.api(Job{Op: "ui.verification", Verify: &on, Password: pass}, owner)
	must(t, err)
	a, _ = request(Job{Op: "key.disable", Name: "managed"}, askNoPassword)
	if _, err = h.api(a, "cli"); err == nil {
		t.Fatal("agent self approval")
	}
	_, err = h.api(a, owner)
	must(t, err)
	if _, err = h.api(a, owner); !errors.Is(err, stale) {
		t.Fatal("mutation replay")
	}
	_, err = h.api(Job{Op: "key.enable", Name: "managed", Role: "codex"}, "cli")
	must(t, err)
	on = false
	_, err = h.api(Job{Op: "ui.verification", Verify: &on, Password: pass}, owner)
	must(t, err)
	a, _ = request(Job{Op: "key.delete", Name: "managed"}, ask)
	if _, err = h.api(a, owner); !errors.Is(err, passwordRequired) {
		t.Fatal("dashboard switch bypass")
	}
	a.Password = pass
	_, err = h.api(a, owner)
	must(t, err)
}

func TestPromptReviewModes(t *testing.T) {
	v, key, actor, reviewer := configuredVault(t)
	requests := 0
	v.dialog = func(_ context.Context, q native.Request) (native.Response, error) {
		if q.ApprovalPassword {
			requests++
			return native.Response{Choice: "cancel"}, nil
		}
		return native.Response{Choice: "approve"}, nil
	}
	request := func(name string) Decision {
		x, err := v.useAs(Job{Op: "action.request", Source: demoSource(name, "https://example.invalid")}, key, actor, false)
		must(t, err)
		return x.(Decision)
	}
	d := request("cancel")
	if d.Status != "pending" || requests != 1 {
		t.Fatal("cancellation must preserve pending ticket")
	}
	x, err := v.useAs(Job{Op: "approval.show", Ticket: d.Ticket}, key, reviewer, false)
	must(t, err)
	view := x.(Inspection)
	if _, err = v.useAs(Job{Op: "approval.approve", Ticket: d.Ticket, Updated: view.Snapshot, Digest: view.Review.Digest}, key, reviewer, false); !errors.Is(err, passwordRequired) {
		t.Fatal("reviewer bypass", err)
	}
	enablePasswordlessReview(t, v, key)
	if request("confirm").Status != "approved" || requests != 1 {
		t.Fatal("passwordless review")
	}
}

func TestPasswordlessCLIConfirmation(t *testing.T) {
	v, key, agent, _ := configuredVault(t)
	enablePasswordlessReview(t, v, key)
	x, err := v.useAs(Job{Op: "action.request", NoPopup: true, Source: demoSource("cli", "https://example.invalid")}, key, agent, false)
	must(t, err)
	id := x.(Decision).Ticket
	for _, step := range []struct{ choice, status string }{{"later", "pending"}, {"approve", "approved"}} {
		prompts := 0
		v.dialog = func(_ context.Context, q native.Request) (native.Response, error) {
			if q.Review == "" || q.ApprovalPassword {
				t.Fatal("unexpected password prompt")
			}
			prompts++
			return native.Response{Choice: step.choice}, nil
		}
		out, err := v.approvals([]string{"approve", id})
		must(t, err)
		if prompts != 1 || out.(RequestInfo).Status != step.status {
			t.Fatal("missing desktop decision")
		}
	}
}

func TestNoDirectCredentialOutput(t *testing.T) {
	v, _ := setup(t)
	t.Setenv("KEYPER_HOME", v.dir)
	if x, err := cli([]string{"get", "manual", "--terminal", "--json"}); err == nil || x != nil || strings.Contains(err.Error(), fixture) {
		t.Fatal("manual CLI reveal")
	}
}
