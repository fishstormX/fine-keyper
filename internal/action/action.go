package action

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/sdk"
)

type Action struct {
	Description string `json:"-"` // Display only. The complete YAML still participates in approval.
	Name        string
	Credential  string
	Type        string
	Method      string
	URL         string
	Headers     map[string]string
	Query       map[string]string
	Form        map[string]string
	JSON        any
	Basic       []string
	Sign        *Signature
	Output      []string
	Script      string
	Inject      []string
	Program     string
	Args        []string
	Env         map[string]string
	Stdin       string
}

type Signature struct {
	Algorithm string
	Key       string
	Message   string
	Encoding  string
}

var token = regexp.MustCompile(`\{\{(secret|input)\.([A-Za-z][A-Za-z0-9_]*)\}\}`)
var headerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
var ErrInvalid = errors.New("invalid action: check YAML and required fields")
var ErrInput = errors.New("missing input, secret field or invalid template")
var ErrOutput = errors.New("output withheld: sensitive data or unsupported response")

const maxOutput = 2 << 20

func Parse(source string) (Action, error) {
	var a Action
	if len(source) > 256<<10 || strings.Contains(strings.ReplaceAll(source, "\r\n", ""), "\r") || strings.ContainsAny(source, "\x1b\u202e\u202d\u2066\u2067\u2068\u2069") {
		return a, ErrInvalid
	}
	d := yaml.NewDecoder(strings.NewReader(source))
	d.KnownFields(true)
	if d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF || !identity.ValidName(a.Name) || !identity.ValidName(a.Credential) {
		return a, ErrInvalid
	}
	if a.Inject != nil {
		// A plaintext script owns its I/O. Reject policy fields that could
		// misleadingly suggest Keyper enforces its destination or output.
		if a.Type != "python" || len(a.Inject) == 0 || strings.TrimSpace(a.Script) == "" ||
			a.URL != "" || a.Method != "" || a.Headers != nil || a.Query != nil ||
			a.Form != nil || a.JSON != nil || a.Basic != nil || a.Sign != nil ||
			a.Output != nil || a.Program != "" || a.Args != nil || a.Env != nil || a.Stdin != "" {
			return a, errors.New("inject requires a standalone Python action without HTTP or command fields")
		}
		seen := map[string]bool{}
		for _, field := range a.Inject {
			if !identity.ValidField(field) || seen[field] {
				return a, errors.New("inject must list distinct credential field names")
			}
			seen[field] = true
		}
		return a, nil
	}
	if a.Type == "command" {
		if !filepath.IsAbs(a.Program) || len(a.Env) == 0 && a.Stdin == "" || a.Script != "" {
			return a, ErrInvalid
		}
		for k, v := range a.Env {
			if strings.Contains(v, "{{") {
				return a, errors.New("command env must be static; pass credential fields through stdin")
			}
			if !identity.ValidField(k) {
				return a, ErrInvalid
			}
		}
		for _, v := range a.Args {
			if strings.Contains(v, "{{") {
				return a, ErrInvalid
			}
		}
		return a, nil
	}
	if a.Type != "http" && a.Type != "python" || a.Type == "python" && a.Script == "" || a.Type == "http" && a.Script != "" {
		return a, ErrInvalid
	}
	if a.Method == "" {
		a.Method = "GET"
	}
	switch a.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return a, ErrInvalid
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || strings.Contains(a.URL, "{{secret.") || strings.Contains(u.Host, "{") {
		return a, errors.New("use a fixed HTTPS origin and a separate query map")
	}
	if len(a.Basic) != 0 && len(a.Basic) != 2 || len(a.Form) > 0 && a.JSON != nil {
		return a, ErrInvalid
	}
	if a.JSON != nil {
		if _, err := json.Marshal(a.JSON); err != nil {
			return a, errors.New("invalid JSON template: use string keys and JSON values")
		}
	}
	for k := range a.Headers {
		if !headerName.MatchString(k) {
			return a, ErrInvalid
		}
		switch strings.ToLower(k) {
		case "host", "content-length", "transfer-encoding", "proxy-authorization", "connection", "upgrade", "trailer":
			return a, ErrInvalid
		}
	}
	if sig := a.Sign; sig != nil {
		if sig.Algorithm != "sha256" && sig.Algorithm != "sha512" || !identity.ValidField(sig.Key) || strings.Contains(sig.Message, "{{secret.") || sig.Encoding != "" && sig.Encoding != "hex" && sig.Encoding != "base64" {
			return a, ErrInvalid
		}
	}
	return a, nil
}

func Fingerprint(a Action, source string) (string, error) {
	h := sha256.New()
	io.WriteString(h, source)
	// Older versions coerced non-string JSON literals to strings. Review
	// those templates again before sending a differently typed body.
	if a.Type == "http" && a.JSON != nil {
		m, flat := a.JSON.(map[string]any)
		for _, v := range m {
			if _, ok := v.(string); !ok {
				flat = false
				break
			}
		}
		if !flat || len(m) == 0 {
			io.WriteString(h, "\x00typed-json-v1")
		}
	}
	if a.Type == "command" || a.Type == "python" {
		executable := a.Program
		if a.Type == "python" {
			executable = sdk.PythonPath()
			if executable == "" {
				return "", errors.New("install Python 3 before approval")
			}
			io.WriteString(h, sdk.Bootstrap())
		}
		io.WriteString(h, "\x00"+executable+"\x00")
		f, err := os.Open(executable)
		if err != nil {
			return "", errors.New("approved executable unavailable")
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return "", ErrInvalid
		}
		if _, err := io.Copy(h, f); err != nil {
			return "", ErrInvalid
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (a Action) Plaintext() bool { return a.Type == "command" || len(a.Inject) > 0 }

// BuiltinHTTP excludes scripts and commands, even those wrapping an HTTPS request.
func (a Action) BuiltinHTTP() bool { return a.Type == "http" && !a.Plaintext() }

// Exercise the actual renderer with placeholders. No secret is decrypted,
// no script is started and no request leaves the process during validation.
func (a Action) ValidateFields(fields []string) error {
	for _, field := range a.Inject {
		if !slices.Contains(fields, field) {
			return errors.New("injected field missing from credential")
		}
	}
	if len(a.Inject) > 0 {
		return nil
	}
	r := render{fields: map[string]string{}, inputs: map[string]string{}}
	for _, f := range fields {
		r.fields[f] = "value"
	}
	if a.Type == "command" {
		r.expand(a.Stdin, false)
		return r.err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return ErrInvalid
	}
	for _, m := range token.FindAllStringSubmatch(string(raw), -1) {
		if m[1] == "input" {
			r.inputs[m[2]] = "value"
		}
	}
	_, err = r.request(context.Background(), a)
	return err
}

func (a Action) Run(ctx context.Context, fields, inputs map[string]string) (any, error) {
	var err error
	var out any
	switch a.Type {
	case "http":
		out, err = call(ctx, a, fields, inputs)
	case "python":
		out, err = python(ctx, a, fields, inputs)
	case "command":
		out, err = command(ctx, a, fields, inputs)
	default:
		return nil, ErrInvalid
	}
	if err == nil {
		err = guardResult(out, fields)
	}

	if err != nil {
		return nil, err
	}
	return out, nil
}
