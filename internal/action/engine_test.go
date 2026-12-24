package action

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/providers"
	"github.com/fishstormX/fine-keyper/sdk"
)

const fixture = "fake_PRIVATE_4080a8"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRendering(t *testing.T) {
	for n, b := range providers.Templates() {
		if _, err := Parse(b); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	fields := map[string]string{"token": fixture}
	a, err := Parse(providers.Templates()["hmac"])
	must(t, err)
	r := render{fields: fields, inputs: map[string]string{"message": "test"}}
	req, err := r.request(context.Background(), a)
	must(t, err)
	mac := hmac.New(sha256.New, []byte(fixture))
	mac.Write([]byte("test"))
	if req.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("wrong signature")
	}
	a, err = Parse(providers.Templates()["gitlab"])
	must(t, err)
	r = render{fields: fields, inputs: map[string]string{"project": "../admin"}}
	if _, err = r.request(context.Background(), a); err == nil {
		t.Fatal("path traversal")
	}
	if _, err = Parse(strings.Replace(providers.Templates()["github"], "api.github.com", "{{input.domain}}", 1)); err == nil {
		t.Fatal("dynamic host")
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

func TestNestedChatTemplate(t *testing.T) {
	a, err := Parse(`name: chat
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

func TestOutputGuardChild(t *testing.T) {
	if os.Getenv("KEYPER_TEST_REFLECTION") != "1" {
		return
	}
	data, _ := io.ReadAll(os.Stdin)
	fmt.Printf(`{"value":"\u%04x%s"}`, data[0], data[1:])
	os.Exit(0)
}

func TestGuardedOutput(t *testing.T) {
	fields := map[string]string{"token": fixture}
	raw := []byte(fixture)
	for _, s := range []string{fixture, base64.RawStdEncoding.EncodeToString(raw), base64.URLEncoding.EncodeToString(raw), hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw))} {
		if !errors.Is(guarded([]byte("value="+s), fields), ErrOutput) {
			t.Fatal("encoded output allowed")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exe, err := os.Executable()
	must(t, err)
	a := Action{Program: exe, Args: []string{"-test.run=^TestOutputGuardChild$"}, Env: map[string]string{"KEYPER_TEST_REFLECTION": "1"}, Stdin: "{{secret.token}}"}
	if x, err := command(ctx, a, fields, nil); x != nil || !errors.Is(err, ErrOutput) {
		t.Fatal("command reflected escaped credential", err)
	}
	if sdk.PythonPath() == "" {
		t.Skip("Python unavailable")
	}
	a = Action{Inject: []string{"token"}, Script: "def main(*, secrets):\n    return {'output': secrets['token'].encode().hex()}\n"}
	if x, err := python(ctx, a, fields, nil); x != nil || !errors.Is(err, ErrOutput) {
		t.Fatal("Python returned credential", err)
	}
}
