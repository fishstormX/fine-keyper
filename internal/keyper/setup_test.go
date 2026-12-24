package keyper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

func TestAgentInitRequiresWindow(t *testing.T) {
	t.Setenv("KEYPER_HOME", t.TempDir())
	t.Setenv("SSH_CONNECTION", "test")
	if _, err := cli([]string{"init", "--prompt", "--manual", "--json"}); err == nil || !strings.Contains(err.Error(), "private terminal") {
		t.Fatal("missing headless handoff", err)
	}
	v, err := openVault(home())
	must(t, err)
	defer v.db.Close()
	if v.id != "" {
		t.Fatal("initialized without confirmation")
	}
	v.promptOnly = true
	v.dialog = func(context.Context, native.Request) (native.Response, error) {
		return native.Response{}, native.ErrCancelled
	}
	if _, err := v.input("New vault password (12+ characters)", true); !errors.Is(err, native.ErrCancelled) {
		t.Fatal("cancel not respected")
	}
	v.dialog = func(_ context.Context, r native.Request) (native.Response, error) {
		if !r.Confirm || r.Review != "" {
			t.Fatal("expected separate confirmation")
		}
		return native.Response{Choice: "input", Values: []string{pass, pass}}, nil
	}
	password, err := v.input("New vault password (12+ characters)", true)
	must(t, err)
	must(t, v.init(password, true))
	if _, err := cli([]string{"init", "--prompt", "--json"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("reinitialization allowed", err)
	}
}

func TestOwnerCredentialSetup(t *testing.T) {
	v, k := setup(t)
	cfg, err := parseAccess("default: {key.add: allow}\nroles: {agent: {key.add: ask}, reader: {}, writer: {key.add: allow}}")
	must(t, err)
	must(t, v.change(k[:32], func(s *State) error { s.Access = cfg; return nil }))
	v.reviewBase = "http://127.0.0.1:17861"
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	auth, err := h.unlock(pass)
	must(t, err)
	job, err := credentialSetup("demo", []string{"token"})
	must(t, err)
	for _, bad := range [][]string{nil, {"a", "a"}, {"bad field"}, make([]string, 17)} {
		if _, err := credentialSetup("demo", bad); err == nil {
			t.Fatal("invalid fields")
		}
	}
	job.Role = "reader"
	if _, err := h.api(job, "cli"); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("denied role", err)
	}
	job.Role = "agent"
	job.Values = map[string]string{"token": fixture}
	if _, err := h.api(job, "cli"); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("accepted client values", err)
	}
	job.Values = nil
	issue := func(j Job) Decision {
		t.Helper()
		x, err := h.api(j, "cli")
		must(t, err)
		d := x.(Decision)
		if d.Status != "pending" || d.ReviewURL != v.reviewBase+"/#new-credential="+d.Ticket {
			t.Fatal("missing form")
		}
		return d
	}
	d := issue(job)
	job.Role = "writer"
	other := issue(job)
	read := Job{Op: "approval.status", Role: "agent", Ticket: d.Ticket}
	x, err := h.api(read, "cli")
	must(t, err)
	info := x.(RequestInfo)
	if !info.OwnerInput || info.Mode != ask {
		t.Fatal("bad ticket")
	}
	approve := Job{Op: "approval.approve", Ticket: d.Ticket, Updated: d.Digest, Values: map[string]string{"token": fixture}}
	if _, err = h.api(approve, auth); !errors.Is(err, passwordRequired) {
		t.Fatal("required password bypass", err)
	}
	approve.Password = pass
	approve.Values = map[string]string{"other": fixture}
	if _, err = h.api(approve, auth); !errors.Is(err, action.ErrInput) {
		t.Fatal("wrong fields", err)
	}
	approve.Values = map[string]string{"token": fixture}
	if _, err = h.api(approve, "cli"); err == nil {
		t.Fatal("requester completed form")
	}
	if _, err = h.api(approve, auth); err != nil {
		t.Fatal(err)
	}
	if _, err = h.api(approve, auth); err == nil {
		t.Fatal("reused ticket")
	}
	approve.Ticket, approve.Updated = other.Ticket, other.Digest
	if _, err = h.api(approve, auth); err == nil {
		t.Fatal("overwrote existing credential")
	}
	x, err = h.api(read, "cli")
	must(t, err)
	if x.(RequestInfo).Status != "approved" {
		t.Fatal("missing receipt")
	}
	s, _, err := v.read(k[:32])
	must(t, err)
	fields, err := s.fields("demo", "managed", k[:32])
	must(t, err)
	if fields["token"] != fixture {
		t.Fatal("wrong stored value")
	}
	raw, err := json.Marshal([]any{x, s.Audit, s.Tickets})
	must(t, err)
	if strings.Contains(string(raw), fixture) {
		t.Fatal("value returned in receipt, audit or tickets")
	}
}

func TestSetupLaunchesLocalTicketOnly(t *testing.T) {
	v := &Vault{dir: t.TempDir()}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_ui/status" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ep := endpoint{Addr: server.Listener.Addr().String(), Control: "test"}
	raw, err := json.Marshal(ep)
	must(t, err)
	must(t, os.WriteFile(v.endpoint(), raw, 0600))
	release := lockPrompt(v.serviceLock())
	if release == nil {
		t.Fatal("test service unavailable")
	}
	defer release()
	d := Decision{Status: "pending", Ticket: strings.Repeat("a", 24), ReviewURL: "https://example.invalid"}
	for op, fragment := range map[string]string{"role.setup": "new-role", "role.request": "role-request", "credential.setup": "new-credential"} {
		var launched []string
		launch := func(url string) bool { launched = append(launched, url); return true }
		expected := server.URL + "/#" + fragment + "=" + d.Ticket
		for _, opts := range []clientOptions{{}, {terminal: true}, {noOpen: true}} {
			out, err := v.presentSetup(op, d, opts, launch)
			must(t, err)
			if out.ReviewURL != expected || out.Opened != (opts == clientOptions{}) {
				t.Fatal("unexpected form routing")
			}
		}
		if len(launched) != 1 || launched[0] != expected {
			t.Fatal("incorrect browser launch")
		}
	}
}

func TestSharedCredentialPrompt(t *testing.T) {
	c := managedCredential("demo", []string{"token"})
	c.Group = "work"
	c.Tags = []string{"old"}
	for _, op := range []string{"update", "key.update"} {
		var prompts int
		v := Vault{dialog: func(context.Context, native.Request) (native.Response, error) {
			prompts++
			return native.Response{Choice: "input", Values: []string{fixture}}, nil
		}}
		j := Job{Op: op, Name: c.Name}
		must(t, v.fillCredential(&j, c, []string{"--fields", "token,account", "--tags", "one,two"}))
		if prompts != 2 || len(j.Values) != 2 || j.Values["token"] != fixture || j.Values["account"] != fixture || j.Item.Group != "work" || strings.Join(j.Item.Tags, ",") != "one,two" {
			t.Fatal("field prompts or metadata changed", op)
		}
		v.dialog = func(context.Context, native.Request) (native.Response, error) {
			return native.Response{}, native.ErrCancelled
		}
		j = Job{Op: op, Name: c.Name}
		if err := v.fillCredential(&j, c, nil); !errors.Is(err, native.ErrCancelled) || j.Values != nil {
			t.Fatal("cancelled input retained", op)
		}
	}
}
