package keyper

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

const accessFixture = `
users:
  self:
    roles: [codex, reader]
    require_role: true
    permissions:
      key.use: allow
      key.delete: ask
      action.add: allow
      key.add: allow
      key.update: ask
      key.disable: allow
roles:
  codex: {key.use: ask, key.delete: allow, action.add: ask, key.add: allow, key.update: allow, key.disable: allow}
  reader: {key.use: allow, key.delete: deny, action.add: allow}
`

func configuredVault(t *testing.T) (*Vault, []byte, Actor, Actor) {
	t.Helper()
	v, k := setup(t)
	t.Setenv("KEYPER_HOME", v.dir)
	cfg, err := parseAccess(accessFixture)
	must(t, err)
	cfg.Users["reviewer"] = Account{Reviewer: true}
	cfg.IDs["another-user"] = "reviewer"
	must(t, v.change(k[:32], func(s *State) error { s.Access = cfg; return nil }))
	if !v.configured() {
		t.Fatal("missing access marker")
	}
	return v, k[:32], localActor("codex"), Actor{ID: "another-user"}
}

func TestUserRoleCeiling(t *testing.T) {
	v, key, a, reviewer := configuredVault(t)
	for _, args := range [][]string{{"--owner", "--role", "codex", "delete", "managed"}, {"run", "test", "--owner"}, {"--socket", "test", "audit", "list", "--owner"}} {
		if _, err := cli(args); !errors.Is(err, identity.ErrForbidden) {
			t.Fatal("owner accepted in delegated context")
		}
	}
	for _, bad := range []string{strings.Replace(accessFixture, "ask", "yes", 1), strings.Replace(accessFixture, "key.use", "bad", 1), strings.Replace(accessFixture, "codex,", "missing,", 1), accessFixture + "unknown: true"} {
		if _, err := parseAccess(bad); err == nil {
			t.Error("invalid access config accepted")
		}
	}
	for _, id := range []Actor{localActor(""), localActor("unknown"), {ID: "not-assigned", Role: "codex"}, {ID: reviewer.ID, Role: "codex"}} {
		if _, err := v.useAs(Job{Op: "permissions"}, key, id, false); err == nil {
			t.Fatal("unassigned subject")
		}
	}
	x, err := cli([]string{"--role", "codex", "permissions", "key.delete"})
	must(t, err)
	r := x.(Rights)
	if r.Permissions["key.delete"] != ask || len(r.Permissions) != 1 || r.Reviewer || r.ID != a.ID {
		t.Fatal("invalid effective permissions")
	}
	if _, err = cli([]string{"--role", "reader", "delete", "managed"}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("delete bypass")
	}
	if _, err = cli([]string{"--role", "codex", "approvals", "approve", "123"}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatal("model got approval rights")
	}
	if _, err = v.useAs(Job{Op: "key.delete", Name: "manual"}, key, a, false); err == nil {
		t.Fatal("manual credential managed via delegated interface")
	}
	var data []byte
	must(t, v.db.QueryRow("SELECT data FROM vault").Scan(&data))
	if _, err = unseal(key, data, "state:"+v.id); err == nil {
		t.Fatal("pre-access reader could ignore permissions")
	}
	if bytes.Contains(data, []byte("codex")) {
		t.Fatal("unencrypted configuration")
	}
}

func TestRequestReviewAndOneUse(t *testing.T) {
	v, key, agent, reviewer := configuredVault(t)
	enablePasswordlessReview(t, v, key)
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+fixture || r.URL.Query().Get("q") != "good" {
			t.Error("wrong request")
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	prev := action.HTTPClient.Transport
	action.HTTPClient.Transport = server.Client().Transport
	defer func() { action.HTTPClient.Transport = prev }()
	must(t, v.change(key, func(s *State) error {
		return s.policy(Job{Op: "policy.add", Policy: Policy{Name: "user", Host: strings.TrimPrefix(server.URL, "https://"), Method: "GET", Field: "token", Header: "authorization", Credential: "managed"}})
	}))
	apply := func(j Job, who Actor) any { t.Helper(); x, err := v.useAs(j, key, who, false); must(t, err); return x }
	request := func(name string) Job {
		return Job{Op: "action.request", Source: demoSource(name, server.URL) + "query: {q: '{{input.q}}'}"}
	}
	auto := apply(request("automatic"), localActor("reader")).(Decision)
	if auto.Status != "approved" || auto.Rule != "user" {
		t.Fatal("allowed proposal did not use policy")
	}
	d := apply(request("review"), agent).(Decision)
	if d.Status != "pending" || d.Ticket == "" {
		t.Fatal("ask overridden by policy")
	}
	approve := func(ticket string) Job {
		t.Helper()
		x := apply(Job{Op: "approval.show", Ticket: ticket}, reviewer).(Inspection)
		j := Job{Op: "approval.approve", Ticket: ticket, Updated: x.Snapshot}
		if x.Review != nil {
			j.Digest = x.Review.Digest
		}
		return j
	}
	j := approve(d.Ticket)
	if _, err := v.useAs(j, key, agent, false); err == nil {
		t.Fatal("self approval")
	}
	apply(j, reviewer)
	run := Job{Op: "run", Name: "review", Values: map[string]string{"q": "good"}}
	d = apply(run, agent).(Decision)
	if d.Status != "pending" || hits.Load() != 0 {
		t.Fatal("ran without approval")
	}
	apply(approve(d.Ticket), reviewer)
	run.Ticket = d.Ticket
	altered := run
	altered.Values = map[string]string{"q": "bad"}
	if _, err := v.useAs(altered, key, agent, false); err == nil {
		t.Fatal("inputs changed")
	}
	if _, err := v.useAs(run, key, localActor("reader"), false); err == nil {
		t.Fatal("role replay")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.useAs(run, key, agent, false); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 || wins.Load() != 1 {
		t.Fatalf("used %d times with %d successes", hits.Load(), wins.Load())
	}
	run.Ticket = ""
	d = apply(run, agent).(Decision)
	apply(approve(d.Ticket), reviewer)
	run.Ticket = d.Ticket
	apply(Job{Op: "key.disable", Name: "managed"}, agent)
	if _, err := v.useAs(run, key, agent, false); err == nil {
		t.Fatal("approved ticket survived credential change")
	}
}

func TestManagedReview(t *testing.T) {
	v, key, agent, reviewer := configuredVault(t)
	enablePasswordlessReview(t, v, key)
	use := func(j Job, a Actor) any { t.Helper(); x, err := v.useAs(j, key, a, false); must(t, err); return x }
	j := Job{Op: "key.add", Name: "new", Item: Credential{Name: "new", Mode: "managed"}, Values: map[string]string{"token": fixture}}
	use(j, agent)
	j.Op = "key.update"
	d := use(j, agent).(Decision)
	view := use(Job{Op: "approval.show", Ticket: d.Ticket}, reviewer).(Inspection)
	out, _ := json.Marshal([]any{view, use(Job{Op: "approval.list"}, reviewer), use(Job{Op: "list"}, reviewer)})
	if bytes.Contains(out, []byte(fixture)) || len(view.Fields) != 1 {
		t.Fatal("secret included in approval or field list missing")
	}
	del := use(Job{Op: "key.delete", Name: "new"}, agent).(Decision)
	use(Job{Op: "approval.approve", Ticket: d.Ticket, Updated: view.Snapshot}, reviewer)
	if _, err := v.useAs(Job{Op: "approval.approve", Ticket: del.Ticket, Updated: del.Digest}, key, reviewer, false); err == nil {
		t.Fatal("stale deletion")
	}
	del = use(Job{Op: "key.delete", Name: "new"}, agent).(Decision)
	use(Job{Op: "approval.reject", Ticket: del.Ticket}, reviewer)
	if use(Job{Op: "approval.status", Ticket: del.Ticket}, agent).(RequestInfo).Status != "rejected" {
		t.Fatal("rejection not visible")
	}
	del = use(Job{Op: "key.delete", Name: "new"}, agent).(Decision)
	use(Job{Op: "approval.approve", Ticket: del.Ticket, Updated: del.Digest}, reviewer)
	s, _, err := v.read(key)
	must(t, err)
	if _, ok := s.Items["new"]; ok {
		t.Fatal("delete did not commit")
	}
	if s.Audit[0].Subject != agent.ID || s.Audit[0].Reviewer != reviewer.ID || s.Audit[0].Role != "codex" {
		t.Fatal("missing audit attribution")
	}
}

func TestAuthenticatedPeer(t *testing.T) {
	v, key, agent, _ := configuredVault(t)
	dir, err := os.MkdirTemp("", "kp")
	must(t, err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "rpc")
	if runtime.GOOS == "windows" {
		path = "test-" + b64.EncodeToString(random(9))
	}
	l, err := identity.Listen(path)
	must(t, err)
	defer l.Close()
	h := serviceHost{v: v, key: key}
	go h.peers(l)
	available, err := cli([]string{"--socket", path, "roles", "--json"})
	must(t, err)
	roles, err := decodeAs[map[string]Grants](available)
	must(t, err)
	if len(roles) != 2 || roles["codex"]["key.use"] != ask {
		t.Fatal("incorrect peer roles")
	}
	data, err := cli([]string{"--socket", path, "--role", "codex", "permissions"})
	must(t, err)
	r, err := decodeAs[Rights](data)
	must(t, err)
	if r.ID != agent.ID || r.Role != "codex" || r.Permissions["key.use"] != ask {
		t.Fatal("incorrect OS identity")
	}
	if _, err = socketCall(path, Job{Op: "permissions", Role: "root"}); err == nil {
		t.Fatal("accepted arbitrary role")
	}
	if _, err = socketCall(path, Job{Op: "get"}); err == nil {
		t.Fatal("delegated retrieval")
	}
	if _, err = socketCall(path, Job{Op: "approval.list", Role: "codex"}); err == nil {
		t.Fatal("model can review")
	}
	d, err := cli([]string{"--socket", path, "--role", "codex", "delete", "managed"})
	must(t, err)
	req, err := decodeAs[Decision](d)
	must(t, err)
	must(t, v.change(key, func(s *State) error {
		ticket := s.Tickets[req.Ticket]
		ticket.Info.Expires = time.Now().Unix() - 1
		s.Tickets[req.Ticket] = ticket
		return nil
	}))
	x, err := socketCall(path, Job{Op: "approval.status", Role: "codex", Ticket: req.Ticket})
	must(t, err)
	expired, err := decodeAs[RequestInfo](x)
	must(t, err)
	if expired.Status != "expired" {
		t.Fatal("expiry not surfaced")
	}
}
