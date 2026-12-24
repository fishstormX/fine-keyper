package keyper

import (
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
	"strings"
	"testing"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/sdk"
)

func TestImportScript(t *testing.T) {
	template := "../../examples/python/github-repos.yaml"
	file := filepath.Join(t.TempDir(), "action.py")
	must(t, os.WriteFile(file, []byte("\ufeff\r\ndef main():\r\n    return 1"), 0600))
	job, err := importAction([]string{template, "--script", file})
	must(t, err)
	must(t, os.Remove(file))
	a, err := action.Parse(job.Source)
	must(t, err)
	if a.Script != "\ndef main():\n    return 1\n" || strings.Contains(job.Source, file) {
		t.Fatal("expected an embedded copy with normalized newlines")
	}
	if _, err := importAction([]string{"../../providers/python.yaml"}); err != nil {
		t.Fatal("inline import failed", err)
	}
	for _, args := range [][]string{
		{template, "--script", file},
		{template, "--script"},
		{template, "--unknown", "../../examples/python/github-repos.py"},
		{"../../providers/python.yaml", "--script", "../../examples/python/github-repos.py"},
		{"../../providers/github.yaml", "--script", "../../examples/python/github-repos.py"},
	} {
		if _, err := importAction(args); err == nil {
			t.Errorf("unexpected import: %v", args)
		}
	}
}

func TestPythonExamples(t *testing.T) {
	if sdk.PythonPath() == "" {
		t.Skip("Python 3 unavailable")
	}
	v, keys := setup(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user/repos":
			q := r.URL.Query()
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+fixture ||
				q.Get("visibility") != "public" || q.Get("affiliation") != "owner" {
				t.Error("wrong GitHub binding")
			}
			switch q.Get("page") {
			case "1":
				io.WriteString(w, "["+strings.Repeat(`{"archived":true},`, 29)+`{"archived":false,"full_name":"demo/one"}]`)
			case "2":
				io.WriteString(w, `[{"archived":false,"full_name":"demo/two","ignored":"private"}]`)
			default:
				t.Error("unexpected page")
			}
		case "/api/v4/projects/42/merge_requests":
			if r.Method != "GET" || r.Header.Get("PRIVATE-TOKEN") != fixture || r.URL.Query().Get("state") != "opened" {
				t.Error("wrong GitLab binding")
			}
			io.WriteString(w, `[{"draft":true,"iid":1},{"draft":false,"iid":2}]`)
		case "/events":
			var payload struct{ Message string }
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Message != `{"build":"17","status":"passed"}` || r.Method != "POST" {
				t.Error("incorrect event")
			}
			mac := hmac.New(sha256.New, []byte(fixture))
			io.WriteString(mac, payload.Message)
			if r.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) {
				t.Error("signature mismatch")
			}
			io.WriteString(w, `{"accepted":true}`)
		default:
			t.Error("unexpected route")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	useTestServer(t, server)

	for _, tc := range []struct {
		file, host, want string
		inputs           map[string]string
	}{
		{"github-repos", "https://api.github.com", `{"repositories":["demo/one","demo/two"]}`, nil},
		{"gitlab-review", "https://gitlab.com", `{"drafts":1,"review_ids":[2]}`, map[string]string{"project": "42"}},
		{"signed-event", "https://example.invalid", `{"accepted":true}`, map[string]string{"build": "17", "status": "passed"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			base := filepath.Join("..", "..", "examples", "python", tc.file)
			job, err := importAction([]string{base + ".yaml", "--script", base + ".py"})
			must(t, err)
			job.Source = strings.Replace(job.Source, tc.host, server.URL, 1)
			a, err := action.Parse(job.Source)
			must(t, err)
			if !strings.HasPrefix(a.URL, server.URL+"/") {
				t.Fatal("test must only address the local server")
			}
			_, err = v.admin(Job{Op: "add", Item: Credential{Name: a.Credential, Mode: "managed"}, Values: map[string]string{"token": fixture}}, keys)
			must(t, err)
			_, err = v.admin(job, keys)
			must(t, err)
			digest, err := action.Fingerprint(a, job.Source)
			must(t, err)
			state, _, err := v.read(keys[:32])
			must(t, err)
			_, err = v.admin(Job{Op: "action.approve", Name: a.Name, Confirm: a.Name, Digest: digest, Updated: state.Items[a.Credential].Updated}, keys)
			must(t, err)
			result, err := v.run(keys[:32], a.Name, tc.inputs)
			must(t, err)
			got, err := json.Marshal(result)
			must(t, err)
			if string(got) != tc.want {
				t.Fatalf("unexpected output for %s", a.Name)
			}
			job.Source += "  # updated\n"
			_, err = v.admin(job, keys)
			must(t, err)
			if _, err = v.run(keys[:32], a.Name, tc.inputs); err == nil {
				t.Fatal("re-import did not revoke approval")
			}
		})
	}
}

func TestPythonChat(t *testing.T) {
	if sdk.PythonPath() == "" {
		t.Skip("Python 3 unavailable")
	}
	prompt := "hello\n\"{{secret.key}}\""
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/chat/completions" || req.Method != "POST" || req.Header.Get("Authorization") != "Bearer "+fixture {
			t.Error("wrong authenticated request")
		}
		var body struct {
			Messages    []struct{ Role, Content string }
			Stream      *bool
			Temperature float64
		}
		if json.NewDecoder(req.Body).Decode(&body) != nil || len(body.Messages) != 2 ||
			body.Messages[1].Role != "user" || body.Messages[1].Content != prompt ||
			body.Stream == nil || *body.Stream || body.Temperature != 0.3 {
			t.Error("expected a typed chat body with literal prompt")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"Hi!"}}]}`)
	}))
	defer server.Close()
	useTestServer(t, server)
	job, err := importAction([]string{"../../examples/python/chat.yaml", "--script", "../../examples/python/chat.py"})
	must(t, err)
	a, err := action.Parse(job.Source)
	must(t, err)
	if a.URL != "https://example.invalid/v1/chat/completions" {
		t.Fatal("unexpected example target")
	}
	a.URL = server.URL + "/v1/chat/completions"
	a.Script = "import keyper\nassert 'secrets' not in keyper.job\n" + a.Script
	out, err := a.Run(context.Background(), map[string]string{"key": fixture}, map[string]string{"prompt": prompt})
	must(t, err)
	if out != "Hi!" {
		t.Fatal("chat response not extracted")
	}
}

func TestTrustedPython(t *testing.T) {
	if sdk.PythonPath() == "" {
		t.Skip("Python 3 unavailable")
	}
	v, keys := setup(t)
	secret := fixture + "'\\\"\n{{input.build}}"
	_, err := v.admin(Job{Op: "add", Item: Credential{Name: "signing", Mode: "managed"}, Values: map[string]string{"key": secret, "other": fixture}}, keys)
	must(t, err)
	job, err := importAction([]string{"../../examples/python/trusted-sign.yaml", "--script", "../../examples/python/trusted-sign.py"})
	must(t, err)
	save := func(j Job) Job {
		t.Helper()
		_, err := v.admin(j, keys)
		must(t, err)
		a, err := action.Parse(j.Source)
		must(t, err)
		digest, err := action.Fingerprint(a, j.Source)
		must(t, err)
		state, _, err := v.read(keys[:32])
		must(t, err)
		return Job{Op: "action.approve", Name: j.Name, Digest: digest, Updated: state.Items[a.Credential].Updated, Confirm: j.Name}
	}
	approval := save(job)
	if _, err = v.admin(approval, keys); err == nil {
		t.Fatal("plaintext access without opt-in")
	}
	approval.AllowPlaintext = true
	_, err = v.admin(approval, keys)
	must(t, err)
	out, err := v.run(keys[:32], job.Name, map[string]string{"build": "42"})
	must(t, err)
	mac := hmac.New(sha256.New, []byte(secret))
	io.WriteString(mac, "keyper-demo:build:42")
	if out.(map[string]any)["signature"] != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("incorrect injected value")
	}
	if _, err = v.run(keys[:32], job.Name, map[string]string{"build": "42", "secrets": "replace"}); err == nil {
		t.Fatal("caller supplied reserved argument")
	}
	job.Source = strings.Split(job.Source, "\nscript:")[0] + `
script: |
  import os, sys, keyper
  def main(*, secrets):
      value = secrets["key"]
      assert value not in repr(sys.argv) and value not in os.environ.values()
      assert value not in keyper.job["source"]
      print(value)
      return sorted(secrets)
`
	next := save(job)
	if _, err = v.admin(approval, keys); err == nil {
		t.Fatal("accepted outdated approval")
	}
	next.AllowPlaintext = true
	_, err = v.admin(next, keys)
	must(t, err)
	out, err = v.run(keys[:32], job.Name, nil)
	must(t, err)
	if list := out.([]any); len(list) != 1 || list[0] != "key" {
		t.Fatal("injected unapproved field")
	}
	job.Source = strings.Replace(job.Source, "return sorted(secrets)", "return value", 1)
	next = save(job)
	next.AllowPlaintext = true
	_, err = v.admin(next, keys)
	must(t, err)
	if out, err = v.run(keys[:32], job.Name, nil); out != nil || !errors.Is(err, action.ErrOutput) {
		t.Fatal("secret echo returned")
	}
	job.Source = strings.Replace(job.Source, "[key]", "[missing]", 1)
	next = save(job)
	next.AllowPlaintext = true
	if _, err = v.admin(next, keys); err == nil {
		t.Fatal("approved missing field")
	}
}

func TestRejectAmbiguousPython(t *testing.T) {
	for _, extra := range []string{"inject: []", "inject: [key, key]", "inject: [key]\nurl: https://example.invalid", "inject: [key]\noutput: [ok]", "inject: [key]\nstdin: bad"} {
		if _, err := action.Parse("name: check\ncredential: managed\ntype: python\nscript: pass\n" + extra); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}
