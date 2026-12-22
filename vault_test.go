package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

const pass = "keyper-demo-only-2026"
const fixture = "fake_PRIVATE_4080a8"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func setup(t *testing.T) (*Vault, []byte) {
	t.Helper()
	keyring.MockInit()
	dir := t.TempDir()
	v, err := openVault(dir)
	must(t, err)
	t.Cleanup(func() { v.db.Close() })
	must(t, v.init(pass, false))
	if !v.system {
		t.Fatal("mock store missing")
	}
	k, err := v.auth(pass)
	must(t, err)
	for _, m := range []string{"manual", "managed"} {
		_, err = v.admin(Job{Op: "add", Item: Credential{Name: m, Mode: m}, Values: map[string]string{"token": fixture}}, k)
		must(t, err)
	}
	return v, k
}
func TestVault(t *testing.T) {
	v, k := setup(t)
	if _, err := v.auth("incorrect"); err == nil {
		t.Fatal("accepted wrong password")
	}
	auto, err := v.auto()
	must(t, err)
	if !bytes.Equal(auto, k[:32]) {
		t.Fatal("wrong key")
	}
	s, _, err := v.read(auto)
	must(t, err)
	if _, err = s.fields("manual", "manual", auto); err == nil {
		t.Fatal("manual compartment exposed")
	}
	if _, err = v.admin(Job{Op: "get", Name: "managed"}, k); err == nil {
		t.Fatal("managed reveal")
	}
	data, err := v.admin(Job{Op: "get", Name: "manual"}, k)
	must(t, err)
	if data.(map[string]string)["token"] != fixture {
		t.Fatal("manual retrieval failed")
	}
	raw, _ := json.Marshal(s.catalog(true))
	if bytes.Contains(raw, []byte(fixture)) {
		t.Fatal("catalog exposed value")
	}
	db, err := os.ReadFile(filepath.Join(v.dir, "vault.db"))
	must(t, err)
	if bytes.Contains(db, []byte(fixture)) || bytes.Contains(db, []byte(pass)) {
		t.Fatal("database exposed plaintext")
	}
	_, err = v.db.Exec("UPDATE vault SET data=zeroblob(90)")
	must(t, err)
	if _, _, err = v.read(auto); err == nil {
		t.Fatal("tamper not detected")
	}
}
func TestMissingKeyring(t *testing.T) {
	keyring.MockInitWithError(keyring.ErrUnsupportedPlatform)
	t.Cleanup(keyring.MockInit)
	dir := t.TempDir()
	t.Setenv("KEYPER_HOME", dir)
	v, err := openVault(dir)
	must(t, err)
	defer v.db.Close()
	must(t, v.init(pass, false))
	if v.system {
		t.Fatal("configured an unavailable keyring")
	}
	status, err := cli([]string{"doctor"})
	must(t, err)
	if status.(map[string]any)["locked"] != true {
		t.Fatal("missing keyring should require manual unlock")
	}
	h := serviceHost{v: v, ep: endpoint{Token: "local"}}
	_, err = h.unlock(pass)
	must(t, err)
	ready, err := h.api(Job{Op: "ready"}, "local")
	must(t, err)
	if ready != true {
		t.Fatal("manual unlock failed")
	}
	must(t, h.lock())
}
func TestRendering(t *testing.T) {
	for n, b := range templates() {
		if _, err := parse(b); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	fields := map[string]string{"token": fixture}
	a, err := parse(templates()["hmac"])
	must(t, err)
	r := render{fields: fields, inputs: map[string]string{"message": "test"}}
	req, err := r.request(context.Background(), a)
	must(t, err)
	mac := hmac.New(sha256.New, []byte(fixture))
	mac.Write([]byte("test"))
	if req.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("wrong signature")
	}
	a, err = parse(templates()["gitlab"])
	must(t, err)
	r = render{fields: fields, inputs: map[string]string{"project": "../admin"}}
	if _, err = r.request(context.Background(), a); err == nil {
		t.Fatal("path traversal")
	}
	if _, err = parse(strings.Replace(templates()["github"], "api.github.com", "{{input.domain}}", 1)); err == nil {
		t.Fatal("dynamic host")
	}
}
func TestRequestBoundaries(t *testing.T) {
	v, k := setup(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fixture {
			http.Error(w, "missing", 401)
			return
		}
		switch r.URL.Path {
		case "/echo":
			io.WriteString(w, fixture)
		case "/redirect":
			http.Redirect(w, r, "/echo", 302)
		case "/fail":
			http.Error(w, fixture, 403)
		default:
			io.WriteString(w, `{"login":"alice","id":23,"sensitive":"omit"}`)
		}
	}))
	defer ts.Close()
	prev := httpClient.Transport
	httpClient.Transport = ts.Client().Transport
	defer func() { httpClient.Transport = prev }()
	for _, route := range []string{"/echo", "/redirect", "/fail", "/ok"} {
		a := Action{Method: "GET", URL: ts.URL + route, Headers: map[string]string{"Authorization": "Bearer {{secret.token}}"}}
		_, err := call(context.Background(), a, map[string]string{"token": fixture}, nil)
		if (route == "/ok") != (err == nil) || err != nil && strings.Contains(err.Error(), fixture) {
			t.Fatalf("unexpected response for %s: %v", route, err)
		}
	}
	for _, kind := range []string{"github", "python"} {
		if kind == "python" && pythonPath() == "" {
			t.Log("python unavailable")
			continue
		}
		src := strings.ReplaceAll(strings.ReplaceAll(templates()[kind], "credential: "+kind, "credential: managed"), "https://api.github.com", ts.URL)
		a, err := parse(src)
		must(t, err)
		save := func() error {
			return v.change(k[:32], func(s *State) error { return s.action(Job{Op: "action.save", Name: a.Name, Source: src}) })
		}
		approve := func() error {
			fp, err := fingerprint(a, src)
			must(t, err)
			return v.change(k[:32], func(s *State) error {
				return s.action(Job{Op: "action.approve", Name: a.Name, Confirm: a.Name, Digest: fp, Updated: s.Items[a.Credential].Updated})
			})
		}
		must(t, save())
		if _, err = v.run(k[:32], a.Name, nil); err == nil {
			t.Fatal("draft ran")
		}
		must(t, approve())
		out, err := v.run(k[:32], a.Name, map[string]string{})
		must(t, err)
		data, _ := json.Marshal(out)
		if !strings.Contains(string(data), "alice") || strings.Contains(string(data), "omit") {
			t.Fatal("projection failed")
		}
		must(t, save())
		if _, err = v.run(k[:32], a.Name, nil); err == nil {
			t.Fatal("edited draft ran")
		}
		must(t, approve())
		_, err = v.admin(Job{Op: "update", Item: Credential{Name: "managed", Mode: "managed"}, Values: map[string]string{"token": fixture}}, k)
		must(t, err)
		if _, err = v.run(k[:32], a.Name, nil); err == nil {
			t.Fatal("approval survived rotation")
		}
	}
}
func TestChild(t *testing.T) {
	if os.Getenv("KEYPER_TEST_MODE") != "child" {
		return
	}
	b, _ := io.ReadAll(os.Stdin)
	if os.Getenv("TEST_SECRET") != "" || string(b) != fixture || os.Getenv("PARENT_SECRET") != "" {
		os.Exit(2)
	}
	os.Stdout.WriteString("ok")
	os.Exit(0)
}
func TestCommand(t *testing.T) {
	t.Setenv("PARENT_SECRET", "private")
	bin, err := os.Executable()
	must(t, err)
	a := Action{Program: bin, Args: []string{"-test.run=^TestChild$"}, Env: map[string]string{"KEYPER_TEST_MODE": "child"}, Stdin: "{{secret.token}}"}
	out, err := command(context.Background(), a, map[string]string{"token": fixture}, nil)
	must(t, err)
	a.Env["TEST_SECRET"] = "{{secret.token}}"
	if _, err = command(context.Background(), a, map[string]string{"token": fixture}, nil); err == nil {
		t.Fatal("secret passed via environment")
	}
	if out != "ok" {
		t.Fatal("wrong child result")
	}
	if _, err = command(context.Background(), a, nil, map[string]string{"extra": "argument"}); err == nil {
		t.Fatal("extra arguments")
	}
}
func TestHost(t *testing.T) {
	v, _ := setup(t)
	h := serviceHost{v: v, ep: endpoint{Addr: "127.0.0.1:12345", Token: "local"}}
	_, err := h.unlock(pass)
	must(t, err)
	if _, err = h.api(Job{Op: "get", Name: "manual", Password: pass}, "local"); err == nil {
		t.Fatal("privileged API exposed")
	}
	r := httptest.NewRequest("POST", "http://"+h.ep.Addr+"/api", nil)
	r.Header.Set("Origin", "https://example.org")
	w := httptest.NewRecorder()
	h.handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross origin allowed")
	}
	must(t, h.lock())
	if _, err = v.auto(); !errors.Is(err, locked) {
		t.Fatal("lock failed")
	}
}
func TestSkills(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", dir)
	}
	_, err := skills([]string{"install", "--all"})
	must(t, err)
	for name, state := range skillStatus() {
		if state != "installed" {
			t.Fatalf("%s: %s", name, state)
		}
	}
	file := filepath.Join(skillDir("claude"), "SKILL.md")
	must(t, os.WriteFile(file, []byte("personal changes"), 0600))
	if _, err = skills([]string{"uninstall", "--all"}); err == nil {
		t.Fatal("did not warn")
	}
	data, _ := os.ReadFile(file)
	if string(data) != "personal changes" {
		t.Fatal("local changes lost")
	}
}
func TestCreateBrowserFixture(t *testing.T) {
	dir := os.Getenv("KEYPER_NEW_TEST_DIR")
	if dir == "" {
		t.Skip("browser fixture only")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("expected nonexistent temporary directory")
	}
	v, err := openVault(dir)
	must(t, err)
	defer v.db.Close()
	must(t, v.init(pass, true))
}
