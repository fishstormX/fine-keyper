package keyper

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/providers"
)

func demoSource(name, origin string) string {
	return "name: " + name + "\ntype: http\ncredential: managed\nurl: " + origin + "/user\nheaders:\n  Authorization: \"Bearer {{secret.token}}\"\n"
}

func TestConfirmations(t *testing.T) {
	for _, test := range []struct {
		kind, answer      string
		inject, allow, ok bool
	}{
		{"http", "\n", false, false, true}, {"http", "y\n", false, false, true}, {"http", "n\n", false, false, false},
		{"http", "", false, false, false}, {"python", "\r\n", false, false, false}, {"python", "demo\n", false, false, true},
		{"python", "demo\n", true, false, false}, {"python", "\n", true, true, false},
		{"python", "demo\n", true, true, true}, {"command", "y\n", false, true, false},
		{"command", "demo \n", false, false, false}, {"command", "demo\n", false, false, true},
	} {
		j := Job{Name: "demo", AllowPlaintext: test.allow}
		r := Review{Type: test.kind}
		if test.inject {
			r.Inject = []string{"token"}
		}
		if err := confirmReview(&j, r, strings.NewReader(test.answer), io.Discard); (err == nil) != test.ok {
			t.Errorf("case %+v: %v", test, err)
		}
	}
	for _, flag := range []string{"--approve", "--allow-plaintext", "--password"} {
		if _, _, err := importOptions([]string{"../../providers/github.yaml", flag}, true); err == nil {
			t.Errorf("request accepted %s", flag)
		}
	}
}

func TestAtomicImport(t *testing.T) {
	v, k := setup(t)
	s, _, err := v.read(k[:32])
	must(t, err)
	src := demoSource("demo", "https://example.invalid")
	r, err := s.review("demo", src)
	must(t, err)
	j := Job{Op: "action.import", Name: "demo", Source: src, Updated: r.Updated, Digest: r.Digest}
	bad := j
	bad.Source += " "
	if _, err = v.admin(bad, k); err == nil {
		t.Fatal("accepted changed source")
	}
	s, _, err = v.read(k[:32])
	must(t, err)
	if len(s.Actions) != 0 {
		t.Fatal("partial import")
	}
	_, err = v.admin(j, k)
	must(t, err)
	s, _, err = v.read(k[:32])
	must(t, err)
	if !s.approved("demo", s.Actions["demo"]) || s.Audit[0].Event != "action.approved.manual" {
		t.Fatal("manual approval missing")
	}
	if _, err = v.admin(j, k); err == nil {
		t.Fatal("overwrote concurrent action")
	}
	bad.Previous = s.Actions["demo"]
	if _, err = v.admin(bad, k); err == nil {
		t.Fatal("bad replacement")
	}
	s, _, err = v.read(k[:32])
	must(t, err)
	if s.Actions["demo"] != bad.Previous {
		t.Fatal("lost previous approval")
	}
	for _, extra := range []string{"json: {nested: ['{{secret.missing}}']}", "query: {q: '{{secret.other}}'}", "sign: {key: missing, algorithm: sha256}"} {
		if _, err = s.review("demo", src+extra); err == nil {
			t.Fatal("missing field accepted")
		}
	}
	must(t, v.change(k[:32], func(s *State) error {
		b := s.Actions["demo"]
		b.Source += " "
		s.Actions["demo"] = b
		return nil
	}))
	if _, err = v.run(k[:32], "demo", nil); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("stale fingerprint ran")
	}
}

func TestPolicyRequests(t *testing.T) {
	v, k := setup(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/user" || r.Header.Get("Authorization") != "Bearer "+fixture {
			t.Error("incorrect request")
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer ts.Close()
	prev := action.HTTPClient.Transport
	action.HTTPClient.Transport = ts.Client().Transport
	defer func() { action.HTTPClient.Transport = prev }()
	u, _ := url.Parse(ts.URL)
	p := Policy{Name: "profile", Host: u.Host, Method: "GET", Path: "/user", Credential: "managed", Field: "token", Header: "authorization"}
	h := serviceHost{v: v, ep: endpoint{Token: "runner"}}
	ui, err := h.unlock(pass)
	must(t, err)
	for _, op := range []string{"action.save", "action.import", "action.approve", "policy.add", "policy.disable", "review"} {
		if _, err = h.api(Job{Op: op, Policy: p, Password: pass}, "runner"); err == nil {
			t.Fatalf("runner gained %s", op)
		}
	}
	request := func(src, want string) Decision {
		t.Helper()
		x, err := h.api(Job{Op: "action.request", Source: src, Policy: p, AllowPlaintext: true, Digest: "untrusted", Name: "untrusted"}, "runner")
		must(t, err)
		d := x.(Decision)
		if d.Status != want {
			t.Fatalf("%s: %s", d.Name, d.Status)
		}
		return d
	}
	request(demoSource("first", ts.URL), "pending")
	_, err = v.admin(Job{Op: "policy.add", Policy: p}, k)
	must(t, err)
	d := request(demoSource("auto", ts.URL), "approved")
	snapshot, _, err := v.read(k[:32])
	must(t, err)
	grant := snapshot.Actions["auto"]
	if grant.Approved == d.Digest || snapshot.catalog(true).Actions["auto"].Approved != d.Digest {
		t.Fatal("legacy client could accept policy grant directly")
	}
	grant.Rule = ""
	if snapshot.approved("auto", grant) {
		t.Fatal("grant survived lost policy reference")
	}
	if request(demoSource("auto", ts.URL), "approved") != d {
		t.Fatal("duplicate request changed decision")
	}
	if d.Rule != p.Name {
		t.Fatal("missing approval rule")
	}
	_, err = h.api(Job{Op: "run", Name: "auto"}, "runner")
	must(t, err)
	if _, err = h.api(Job{Op: "action.request", Source: demoSource("auto", ts.URL) + " "}, "runner"); err == nil {
		t.Fatal("request overwrote action")
	}
	for name, edit := range map[string]func(string) string{
		"method":   func(s string) string { return s + "method: POST" },
		"path":     func(s string) string { return strings.Replace(s, "/user", "/users", 1) },
		"host":     func(s string) string { return strings.Replace(s, ts.URL, "https://example.invalid", 1) },
		"query":    func(s string) string { return s + "query: {x: '{{secret.token}}'}" },
		"body":     func(s string) string { return s + "json: {data: ['{{secret.token}}']}" },
		"override": func(s string) string { return s + "  X-HTTP-Method-Override: DELETE" },
		"python":   func(s string) string { return strings.Replace(s, "type: http", "type: python\nscript: pass", 1) },
		"other":    func(s string) string { return strings.Replace(s, "managed", "manual", 1) },
		"inject": func(string) string {
			return "name: inject\ntype: python\ncredential: managed\ninject: [token]\nscript: pass"
		},
		"command": func(string) string {
			return strings.Replace(providers.Templates()["command"], "credential: command", "credential: managed", 1)
		},
	} {
		pending := request(edit(demoSource(name, ts.URL)), "pending")
		if _, err = v.run(k[:32], pending.Name, nil); err == nil {
			t.Fatal("pending request ran")
		}
	}
	x, err := h.api(Job{Op: "review", Name: "first"}, ui)
	must(t, err)
	r := x.(Review)
	_, err = h.api(Job{Op: "action.approve", Name: "first", Digest: r.Digest, Updated: r.Updated}, ui)
	must(t, err)
	_, err = v.admin(Job{Op: "policy.disable", Name: p.Name}, k)
	must(t, err)
	if _, err = v.run(k[:32], "auto", nil); err == nil {
		t.Fatal("disabled policy ran")
	}
	_, err = v.run(k[:32], "first", nil)
	must(t, err)
	s, _, err := v.read(k[:32])
	must(t, err)
	events := map[string]bool{}
	for _, event := range s.Audit {
		events[event.Event] = true
		if event.Event == "action.approved.policy" && (event.Name != "auto" || event.Rule != p.Name || event.Digest != d.Digest || event.At == "") {
			t.Fatal("incomplete audit")
		}
	}
	for _, event := range []string{"action.approved.manual", "action.approved.policy", "action.request.pending"} {
		if !events[event] {
			t.Fatal(event)
		}
	}
	p.Name = "second"
	_, err = v.admin(Job{Op: "policy.add", Policy: p}, k)
	must(t, err)
	request(demoSource("second", ts.URL), "approved")
	for _, op := range []string{"disable", "enable"} {
		_, err = v.admin(Job{Op: op, Name: "managed"}, k)
		must(t, err)
	}
	if _, err = h.api(Job{Op: "action.approve", Name: "first", Digest: r.Digest, Updated: r.Updated}, ui); err == nil {
		t.Fatal("stale review survived credential disable")
	}
	for _, name := range []string{"first", "second"} {
		if _, err = v.run(k[:32], name, nil); err == nil {
			t.Fatal("approval survived disable")
		}
	}
	request(demoSource("third", ts.URL), "pending")
	data, _ := json.Marshal(s.catalog(true))
	if bytes.Contains(data, []byte(fixture)) {
		t.Fatal("exposed credential")
	}
}

func TestLockedInbox(t *testing.T) {
	v, k := setup(t)
	t.Setenv("KEYPER_HOME", v.dir)
	_, err := v.local(Job{Op: "lock"})
	must(t, err)
	src := demoSource("queued", "https://example.invalid")
	file := filepath.Join(t.TempDir(), "queued.yaml")
	must(t, os.WriteFile(file, []byte(src), 0600))
	result, err := cli([]string{"action", "request", file})
	must(t, err)
	if result.(Decision).Status != "pending" {
		t.Fatal("granted while locked")
	}
	var msg []byte
	must(t, v.db.QueryRow("SELECT message FROM inbox").Scan(&msg))
	if bytes.Contains(msg, []byte("example.invalid")) {
		t.Fatal("cleartext inbox")
	}
	s, _, err := v.read(k[:32])
	must(t, err)
	if len(s.Actions) > 0 {
		t.Fatal("locked catalog changed")
	}
	h := serviceHost{v: v}
	ui, err := h.unlock(pass)
	must(t, err)
	x, err := h.api(Job{Op: "list"}, ui)
	must(t, err)
	if x.(Catalog).Actions["queued"].Source != src {
		t.Fatal("proposal not restored")
	}
	var count int
	must(t, v.db.QueryRow("SELECT count(*) FROM inbox").Scan(&count))
	if count != 0 {
		t.Fatal("queue not drained")
	}
}
