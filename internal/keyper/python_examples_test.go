package keyper

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	prev := action.HTTPClient.Transport
	action.HTTPClient.Transport = server.Client().Transport
	defer func() { action.HTTPClient.Transport = prev }()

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
