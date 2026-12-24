package keyper

import (
	"context"
	"errors"
	"testing"

	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

func TestNamedRoleDiscovery(t *testing.T) {
	v, key, actor, reviewer := configuredVault(t)
	must(t, v.change(key, func(s *State) error {
		s.Access.Roles["unassigned"] = Grants{"key.use": allow}
		return nil
	}))
	x, err := cli([]string{"roles", "--json"})
	must(t, err)
	roles := x.(map[string]Grants)
	if len(roles) != 2 || roles["codex"]["key.delete"] != ask || roles["reader"]["key.delete"] != deny {
		t.Fatal("missing role or account ceiling")
	}
	for _, a := range []Actor{actor, {ID: "foreign"}} {
		if _, err := v.useAs(Job{Op: "roles"}, key, a, false); !errors.Is(err, identity.ErrForbidden) {
			t.Fatal("invalid discovery context")
		}
	}
	x, err = v.useAs(Job{Op: "roles"}, key, reviewer, false)
	must(t, err)
	if len(x.(map[string]Grants)) != 0 {
		t.Fatal("reviewer can see unrelated roles")
	}
	cfg, err := parseAccess("default: {key.use: allow}\nroles:\n  codex: {key.use: ask_no_password}\n")
	must(t, err)
	must(t, v.change(key, func(s *State) error { s.Access = cfg; return nil }))
	x, err = cli([]string{"roles", "--json"})
	must(t, err)
	if r := x.(map[string]Grants); len(r) != 1 || r["codex"]["key.use"] != askNoPassword {
		t.Fatal("unexpected default role or missing named role")
	}
}

func TestAgentInitiatesOwnerPrompt(t *testing.T) {
	v, key, actor, reviewer := configuredVault(t)
	h := serviceHost{v: v, key: key, ep: endpoint{Token: "cli"}}
	submit := func(j Job) string {
		t.Helper()
		j.NoPopup = true
		x, err := v.useAs(j, key, actor, false)
		must(t, err)
		return x.(Decision).Ticket
	}
	id := submit(Job{Op: "action.request", Source: demoSource("remote", "https://example.invalid")})
	request := Job{Op: "approval.prompt", Role: actor.Role, Ticket: id, Confirm: "remote", AllowPlaintext: true, Name: "untrusted"}
	v.dialog = func(context.Context, native.Request) (native.Response, error) {
		t.Fatal("unexpected prompt")
		return native.Response{}, nil
	}
	for _, a := range []Actor{localActor("reader"), reviewer, {ID: "foreign", Role: "codex"}} {
		if _, err := v.useAs(request, key, a, false); err == nil {
			t.Fatal("prompt for another identity")
		}
	}
	if _, err := cli([]string{"--role", "codex", "approve", id, "--allow-plaintext"}); err == nil {
		t.Fatal("unexpected confirmation flag")
	}
	x, err := cli([]string{"--role", "codex", "approve", id, "--terminal", "--json"})
	must(t, err)
	if d := x.(Decision); d.Status != "pending" || d.Ticket != id || d.Next != ownerConfirmation || d.OwnerCommand != "keyper approvals approve "+id+" --terminal" || d.Message == "" {
		t.Fatal("no desktop must keep original ticket")
	}
	if _, err := cli([]string{"--role", "codex", "approve", id + ";echo", "--terminal"}); !errors.Is(err, stale) {
		t.Fatal("invalid ticket accepted")
	}
	v.dialog = func(context.Context, native.Request) (native.Response, error) {
		return native.Response{}, native.ErrUnavailable
	}
	x, err = h.api(request, "cli")
	must(t, err)
	if d := x.(Decision); d.Next != ownerConfirmation || d.Prompted || d.Status != "pending" {
		t.Fatal("no owner instructions when the helper is unavailable")
	}
	v.dialog = func(context.Context, native.Request) (native.Response, error) {
		t.Fatal("unexpected prompt")
		return native.Response{}, nil
	}
	for _, j := range []Job{{Op: "action.request", Source: "name: script\ntype: python\ncredential: managed\ninject: [token]\nscript: pass"}, {Op: "key.delete", Name: "managed"}} {
		ticket := submit(j)
		x, err := cli([]string{"--role", "codex", "approve", ticket, "--terminal", "--json"})
		must(t, err)
		command := "keyper approvals approve " + ticket + " --terminal"
		next := ownerConfirmation
		if j.Op == "action.request" {
			command += " --allow-plaintext"
			next = ownerPlaintextConfirmation
		}
		if d := x.(Decision); d.Status != "pending" || d.Next != next || d.OwnerCommand != command {
			t.Fatal("wrong owner instructions")
		}
	}
	v.dialog = fakeDialog("later")
	x, err = h.api(request, "cli")
	must(t, err)
	if d := x.(Decision); !d.Prompted || d.Status != "pending" || d.Next != "" {
		t.Fatal("later must keep the ticket")
	}
	confirmations, passwords := 0, 0
	v.dialog = func(_ context.Context, q native.Request) (native.Response, error) {
		if q.ApprovalPassword {
			passwords++
			return native.Response{Choice: "input", Values: []string{pass}}, nil
		}
		confirmations++
		if q.Review == "" {
			t.Fatal("missing review")
		}
		return native.Response{Choice: "approve"}, nil
	}
	x, err = h.api(request, "cli")
	must(t, err)
	if d := x.(Decision); d.Status != "approved" || d.Name != "remote" || d.Next != "" || passwords != 1 || confirmations != 1 {
		t.Fatal("owner confirmation missing")
	}
	if _, err = h.api(request, "cli"); !errors.Is(err, stale) {
		t.Fatal("prompt replay")
	}
	enablePasswordlessReview(t, v, key)
	request.Ticket = submit(Job{Op: "run", Name: "remote"})
	x, err = h.api(request, "cli")
	must(t, err)
	if x.(Decision).Status != "approved" || passwords != 1 || confirmations != 2 {
		t.Fatal("wrong passwordless flow")
	}
	x, err = v.useAs(Job{Op: "approval.status", Ticket: request.Ticket}, key, actor, false)
	must(t, err)
	if x.(RequestInfo).Status != "approved" {
		t.Fatal("prompt spent the run grant")
	}
}
