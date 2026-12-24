package keyper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/providers"
	"github.com/fishstormX/fine-keyper/sdk"
)

const pass = "keyper-demo-only-2026"

func useTestServer(t *testing.T, server *httptest.Server) {
	t.Helper()
	previous := action.HTTPClient.Transport
	action.HTTPClient.Transport = server.Client().Transport
	t.Cleanup(func() { action.HTTPClient.Transport = previous })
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
	useTestServer(t, ts)
	for _, route := range []string{"/echo", "/redirect", "/fail", "/ok"} {
		a := action.Action{Type: "http", Method: "GET", URL: ts.URL + route, Headers: map[string]string{"Authorization": "Bearer {{secret.token}}"}}
		_, err := a.Run(context.Background(), map[string]string{"token": fixture}, nil)
		if (route == "/ok") != (err == nil) || err != nil && strings.Contains(err.Error(), fixture) {
			t.Fatalf("unexpected response for %s: %v", route, err)
		}
	}
	for _, kind := range []string{"github", "python"} {
		if kind == "python" && sdk.PythonPath() == "" {
			t.Log("python unavailable")
			continue
		}
		src := strings.ReplaceAll(strings.ReplaceAll(providers.Templates()[kind], "credential: "+kind, "credential: managed"), "https://api.github.com", ts.URL)
		a, err := action.Parse(src)
		must(t, err)
		save := func() error {
			return v.change(k[:32], func(s *State) error { return s.action(Job{Op: "action.save", Name: a.Name, Source: src}) })
		}
		approve := func() error {
			fp, err := action.Fingerprint(a, src)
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

func (v *Vault) run(key []byte, name string, inputs map[string]string) (any, error) {
	return v.use(Job{Op: "run", Name: name, Values: inputs}, key)
}

const fixture = "fake_PRIVATE_4080a8"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
