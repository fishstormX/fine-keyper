package keyper

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/providers"
)

func TestRoleOnlyAccess(t *testing.T) {
	cfg, err := parseAccess("default: {key.delete: ask_no_password, key.use: allow}\nroles:\n  codex: {key.delete: ask}\n")
	must(t, err)
	s := State{Access: cfg}
	r, err := s.rights(localActor("codex"))
	must(t, err)
	if r.Permissions["key.delete"] != ask || r.Permissions["key.use"] != deny || r.Permissions["key.read"] != deny || r.Reviewer {
		t.Fatal("named role must not inherit omitted operations")
	}
	r, err = s.rights(localActor(""))
	must(t, err)
	if r.Permissions["key.delete"] != askNoPassword || r.Permissions["key.use"] != allow {
		t.Fatal("wrong default")
	}
	for _, a := range []Actor{localActor("unknown"), {ID: "other", Role: "codex"}} {
		if _, err = s.rights(a); err == nil {
			t.Fatal("role bypass")
		}
	}
	for _, src := range []string{"default: {key.read: allow}", "default: {}\nusers: {self: {}}", "default: {key.use: invalid}"} {
		if _, err = parseAccess(src); err == nil {
			t.Fatal("invalid config")
		}
	}
	old, err := parseAccess(accessFixture)
	must(t, err)
	s.Access = old
	migrated := s.accessView().Suggested
	if migrated == nil || len(*migrated.Default) != 0 || migrated.Roles["codex"]["key.delete"] != deny {
		t.Fatal("unsafe migration")
	}
}

func TestBrowserVerification(t *testing.T) {
	v, _ := setup(t)
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	token, err := h.unlock(pass)
	must(t, err)
	on, off := true, false
	get := Job{Op: "get", Name: "manual"}
	toggle := Job{Op: "ui.verification", Verify: &on}
	if _, err = h.api(get, token); err != nil {
		t.Fatal(err)
	}
	if _, err = h.api(Job{Op: "get", Name: "managed"}, token); err == nil {
		t.Fatal("managed revealed")
	}
	if _, err = h.api(toggle, token); err == nil {
		t.Fatal("toggle without auth")
	}
	toggle.Password = pass
	if _, err = h.api(toggle, "cli"); err == nil {
		t.Fatal("cli changed verification")
	}
	_, err = h.api(toggle, token)
	must(t, err)
	if len(h.manual) > 0 {
		t.Fatal("manual key retained")
	}
	previous := token
	token, err = h.unlock(pass)
	must(t, err)
	if _, err = h.api(get, previous); err == nil {
		t.Fatal("session retained")
	}
	for _, j := range []Job{get, {Op: "add"}, {Op: "group", Name: "test"}, {Op: "action.save"}, {Op: "action.approve"}, {Op: "approval.reject"}, {Op: "run"}} {
		if _, err = h.api(j, token); !errors.Is(err, badPassword) {
			t.Fatal("verification missing", j.Op, err)
		}
	}
	get.Password = pass
	_, err = h.api(get, token)
	must(t, err)
	toggle.Verify = &off
	_, err = h.api(toggle, token)
	must(t, err)
	get.Password = ""
	_, err = h.api(get, token)
	must(t, err)
	// The signed-in tab can create both objects immediately after switching
	// verification off. A CLI service token does not inherit this capability.
	for _, j := range []Job{
		{Op: "add", Item: Credential{Name: "github", Mode: "managed"}, Values: map[string]string{"token": fixture}},
		{Op: "action.save", Source: providers.Templates()["github"]},
	} {
		if _, err = h.api(j, "cli"); err == nil {
			t.Fatalf("CLI inherited dashboard access for %s", j.Op)
		}
		_, err = h.api(j, token)
		must(t, err)
	}
	must(t, h.lock())
	if len(h.manual) > 0 {
		t.Fatal("lock retained key")
	}
	if _, err = h.api(get, token); err == nil {
		t.Fatal("locked")
	}
}

func TestBrowserTicketExpiry(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	owner, err := h.unlock(pass)
	must(t, err)
	proposal := Job{Op: "action.request", Source: demoSource("new", "https://example.invalid"), NoPopup: true}
	x, err := h.api(proposal, "cli")
	must(t, err)
	id := x.(Decision).Ticket
	view, err := h.api(Job{Op: "approval.show", Ticket: id}, owner)
	must(t, err)
	inspection := view.(Inspection)
	must(t, v.change(k[:32], func(s *State) error {
		ticket := s.Tickets[id]
		ticket.Info.Expires = time.Now().Unix() - 1
		s.Tickets[id] = ticket
		return nil
	}))
	x, err = h.api(Job{Op: "list"}, owner)
	must(t, err)
	records := x.(Catalog).Requests
	if len(records) != 1 || records[0].Status != "expired" {
		t.Fatal("expiry missing")
	}
	if _, err = h.api(Job{Op: "action.approve", Name: "new", Digest: inspection.Review.Digest, Updated: inspection.Review.Updated}, owner); !errors.Is(err, stale) {
		t.Fatal("expired proposal accepted", err)
	}
	x, err = h.api(proposal, "cli")
	must(t, err)
	next := x.(Decision).Ticket
	if next == id || next == "" {
		t.Fatal("did not renew")
	}
	j := Job{Op: "approval.approve", Ticket: id, Updated: inspection.Snapshot, Digest: inspection.Review.Digest}
	if _, err = h.api(j, owner); !errors.Is(err, stale) {
		t.Fatal("old ticket approved")
	}
	j.Ticket = next
	_, err = h.api(j, owner)
	must(t, err)
	x, err = h.api(Job{Op: "approval.status", Ticket: id}, "cli")
	must(t, err)
	if x.(RequestInfo).Status != "expired" {
		t.Fatal("lost expiry on requeue")
	}
}

func TestDashboardPort(t *testing.T) {
	v := Vault{uiPort: dashboardPort}
	if v.dashboardAddr() != "127.0.0.1:17861" {
		t.Fatal("port")
	}
	for _, args := range []string{"--port 0", "--port -1", "start --port 65536", "--port fake", "--port 8080 --port 8081", "--no-open stop"} {
		v := Vault{dir: t.TempDir()}
		if _, err := v.dashboard(strings.Fields(args), clientOptions{}); err == nil {
			t.Fatal("accepted invalid args", args)
		}
	}
}

func TestDashboardControl(t *testing.T) {
	stopped := false
	h := &serviceHost{
		ep:      endpoint{Addr: "127.0.0.1:3000", Token: "runner", Control: "control"},
		browser: "browser", stop: func() { stopped = true },
	}
	handler := h.handler()
	call := func(op, token, origin string) int {
		r := httptest.NewRequest(http.MethodPost, "http://"+h.ep.Addr+"/_ui/"+op, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, token := range []string{"", h.ep.Token, h.browser} {
		if call("stop", token, "") != 403 || stopped {
			t.Fatal("invalid shutdown authority")
		}
	}
	if call("stop", h.ep.Control, "http://"+h.ep.Addr) != 403 || stopped {
		t.Fatal("browser shutdown")
	}
	if call("status", h.ep.Control, "") != 204 || stopped {
		t.Fatal("status")
	}
	h.jobs.RLock()
	if call("stop", h.ep.Control, "") != 409 || stopped {
		t.Fatal("interrupted a run")
	}
	h.jobs.RUnlock()
	if call("stop", h.ep.Control, "") != 204 || !stopped || h.jobs.TryRLock() {
		t.Fatal("shutdown admission")
	}
}

func TestDashboardStaleSession(t *testing.T) {
	v := &Vault{dir: t.TempDir()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("contacted a stale HTTP server")
	}))
	defer srv.Close()
	// Stale PID deliberately points at this process.
	raw, err := json.Marshal(endpoint{Addr: strings.TrimPrefix(srv.URL, "http://"), Control: "expired", PID: os.Getpid()})
	must(t, err)
	must(t, os.WriteFile(v.endpoint(), raw, 0600))
	for _, op := range []string{"stop", "status", "start"} {
		if _, err := v.dashboard([]string{op}, clientOptions{}); !errors.Is(err, errUIControl) {
			t.Fatal("stale session", op, err)
		}
	}
}
