package main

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
	"strings"
	"testing"
)

func TestNestedChatTemplate(t *testing.T) {
	a, err := parse(`name: chat
type: http
credential: demo
method: POST
url: https://example.invalid/v1/chat/completions
headers:
  Authorization: "Bearer {{secret.key}}"
json:
  model: test
  messages:
    - role: user
      content: "{{input.prompt}}"
  temperature: 0.25
  stream: false
  extra: {stop: null}
`)
	must(t, err)
	prompt := "hello \"🙂\"\n{{secret.key}}"
	r := render{fields: map[string]string{"key": fixture}, inputs: map[string]string{"prompt": prompt}}
	req, err := r.request(context.Background(), a)
	must(t, err)
	defer req.Body.Close()
	var data map[string]any
	must(t, json.NewDecoder(req.Body).Decode(&data))
	if req.Header.Get("Authorization") != "Bearer "+fixture || data["messages"].([]any)[0].(map[string]any)["content"] != prompt || data["stream"] != false || data["temperature"] != 0.25 || data["extra"].(map[string]any)["stop"] != nil {
		t.Fatal("nested JSON or escaping changed")
	}
}

func TestPythonChat(t *testing.T) {
	if pythonPath() == "" {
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
	old := httpClient.Transport
	httpClient.Transport = server.Client().Transport
	defer func() { httpClient.Transport = old }()
	job, err := importAction([]string{"examples/python/chat.yaml", "--script", "examples/python/chat.py"})
	must(t, err)
	a, err := parse(job.Source)
	must(t, err)
	if a.URL != "https://example.invalid/v1/chat/completions" {
		t.Fatal("unexpected example target")
	}
	a.URL = server.URL + "/v1/chat/completions"
	a.Script = "import keyper\nassert 'secrets' not in keyper.job\n" + a.Script
	out, err := python(context.Background(), a, map[string]string{"key": fixture}, map[string]string{"prompt": prompt})
	must(t, err)
	if out != "Hi!" {
		t.Fatal("chat response not extracted")
	}
}

func TestTrustedPython(t *testing.T) {
	if pythonPath() == "" {
		t.Skip("Python 3 unavailable")
	}
	v, keys := setup(t)
	secret := fixture + "'\\\"\n{{input.build}}"
	_, err := v.admin(Job{Op: "add", Item: Credential{Name: "signing", Mode: "managed"}, Values: map[string]string{"key": secret, "other": fixture}}, keys)
	must(t, err)
	job, err := importAction([]string{"examples/python/trusted-sign.yaml", "--script", "examples/python/trusted-sign.py"})
	must(t, err)
	save := func(j Job) Job {
		t.Helper()
		_, err := v.admin(j, keys)
		must(t, err)
		a, err := parse(j.Source)
		must(t, err)
		digest, err := fingerprint(a, j.Source)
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
	if out, err = v.run(keys[:32], job.Name, nil); out != nil || !errors.Is(err, errOutput) {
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
		if _, err := parse("name: check\ncredential: managed\ntype: python\nscript: pass\n" + extra); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}
