package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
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
var errAction = errors.New("invalid action: check YAML and required fields")
var errInput = errors.New("missing input, secret field or invalid template")
var errOutput = errors.New("output withheld: sensitive data or unsupported response")

const maxOutput = 2 << 20

func parse(source string) (Action, error) {
	var a Action
	if len(source) > 256<<10 || strings.Contains(strings.ReplaceAll(source, "\r\n", ""), "\r") || strings.ContainsAny(source, "\x1b\u202e\u202d\u2066\u2067\u2068\u2069") {
		return a, errAction
	}
	d := yaml.NewDecoder(strings.NewReader(source))
	d.KnownFields(true)
	if d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF || !validName.MatchString(a.Name) || !validName.MatchString(a.Credential) {
		return a, errAction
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
			if !fieldName.MatchString(field) || seen[field] {
				return a, errors.New("inject must list distinct credential field names")
			}
			seen[field] = true
		}
		return a, nil
	}
	if a.Type == "command" {
		if !filepath.IsAbs(a.Program) || len(a.Env) == 0 && a.Stdin == "" || a.Script != "" {
			return a, errAction
		}
		for k, v := range a.Env {
			if strings.Contains(v, "{{") {
				return a, errors.New("command env must be static; pass credential fields through stdin")
			}
			if !fieldName.MatchString(k) {
				return a, errAction
			}
		}
		for _, v := range a.Args {
			if strings.Contains(v, "{{") {
				return a, errAction
			}
		}
		return a, nil
	}
	if a.Type != "http" && a.Type != "python" || a.Type == "python" && a.Script == "" || a.Type == "http" && a.Script != "" {
		return a, errAction
	}
	if a.Method == "" {
		a.Method = "GET"
	}
	switch a.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return a, errAction
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || strings.Contains(a.URL, "{{secret.") || strings.Contains(u.Host, "{") {
		return a, errors.New("use a fixed HTTPS origin and a separate query map")
	}
	if len(a.Basic) != 0 && len(a.Basic) != 2 || len(a.Form) > 0 && a.JSON != nil {
		return a, errAction
	}
	if a.JSON != nil {
		if _, err := json.Marshal(a.JSON); err != nil {
			return a, errors.New("invalid JSON template: use string keys and JSON values")
		}
	}
	for k := range a.Headers {
		if !headerName.MatchString(k) {
			return a, errAction
		}
		switch strings.ToLower(k) {
		case "host", "content-length", "transfer-encoding", "proxy-authorization", "connection", "upgrade", "trailer":
			return a, errAction
		}
	}
	if sig := a.Sign; sig != nil {
		if sig.Algorithm != "sha256" && sig.Algorithm != "sha512" || !fieldName.MatchString(sig.Key) || strings.Contains(sig.Message, "{{secret.") || sig.Encoding != "" && sig.Encoding != "hex" && sig.Encoding != "base64" {
			return a, errAction
		}
	}
	return a, nil
}
func fingerprint(a Action, source string) (string, error) {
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
			executable = pythonPath()
			if executable == "" {
				return "", errors.New("install Python 3 before approval")
			}
			io.WriteString(h, sdk)
		}
		io.WriteString(h, "\x00"+executable+"\x00")
		f, err := os.Open(executable)
		if err != nil {
			return "", errors.New("approved executable unavailable")
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return "", errAction
		}
		if _, err := io.Copy(h, f); err != nil {
			return "", errAction
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (s *State) action(j Job) error {
	b, ok := s.Actions[j.Name]
	switch j.Op {
	case "action.save", "action.import":
		a, err := parse(j.Source)
		if err != nil {
			return err
		}
		if a.Name != j.Name {
			return errAction
		}
		if j.Op == "action.import" && b != j.Previous {
			return errors.New("action changed during review; nothing imported")
		}
		s.cancelProposals(j.Name)
		s.Actions[j.Name] = Binding{Source: j.Source}
		s.record("action.save", j.Name)
		if j.Op == "action.import" {
			return s.approve(j)
		}
		return nil
	case "action.approve":
		if !b.Requested {
			return s.approve(j)
		}
		// Resolving a proposal by name must obey the same expiry and
		// revision checks as deciding its ticket directly.
		now := time.Now().Unix()
		for _, t := range s.Tickets {
			i := t.Info
			if i.Op != "action.add" || i.Name != j.Name || i.Status != "pending" || i.Expires <= now {
				continue
			}
			fp, err := s.snapshot(i.Op, i.Name, t.Payload)
			if err != nil || fp != i.Snapshot {
				continue
			}
			rights, err := s.rights(i.Actor)
			if err != nil || rights.Permissions[i.Op] == deny {
				return forbidden
			}
			if rights.Permissions[i.Op] == ask && !j.passwordVerified {
				return passwordRequired
			}
			if err = s.approve(j); err != nil {
				return err
			}
			s.finish(t, "approved", "owner")
			return nil
		}
		return stale
	case "action.disable":
		if !ok {
			return errAction
		}
		b.Approved, b.Rule, b.Requested = "", "", false
		s.Actions[j.Name] = b
	case "action.delete":
		if !ok {
			return errAction
		}
		delete(s.Actions, j.Name)
	default:
		return errAction
	}
	s.cancelProposals(j.Name)
	s.record(j.Op, j.Name)
	return nil
}

type render struct {
	fields, inputs map[string]string
	typed          map[string]any
	signature      string
	err            error
}

// Walk the approved template only. Values supplied by Python are data,
// even when a string inside them looks like another template reference.
func (r *render) jsonValue(value any) any {
	switch v := value.(type) {
	case string:
		if m := token.FindStringSubmatch(v); m != nil && m[0] == v && m[1] == "input" {
			if supplied, ok := r.typed[m[2]]; ok {
				return supplied
			}
		}
		return r.expand(v, false)
	case []any:
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = r.jsonValue(item)
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(v))
		for k, item := range v {
			result[k] = r.jsonValue(item)
		}
		return result
	default:
		return v
	}
}

func (r *render) expand(template string, path bool) string {
	if strings.Contains(strings.ReplaceAll(token.ReplaceAllString(template, ""), "{{signature}}", ""), "{{") {
		r.err = errInput
		return ""
	}
	if strings.Contains(template, "{{signature}}") && (r.signature == "" || path) {
		r.err = errInput
		return ""
	}
	return token.ReplaceAllStringFunc(strings.ReplaceAll(template, "{{signature}}", r.signature), func(t string) string {
		m := token.FindStringSubmatch(t)
		v, ok := r.inputs[m[2]]
		if m[1] == "secret" {
			v, ok = r.fields[m[2]]
			if path {
				ok = false
			}
		}
		if !ok || path && (v == "." || v == ".." || v == "" || strings.ContainsAny(v, "/\\%?#\r\n")) {
			r.err = errInput
			return ""
		}
		if path {
			return url.PathEscape(v)
		}
		return v
	})
}
func (r *render) sign(sig *Signature) {
	if sig == nil {
		return
	}
	k, ok := r.fields[sig.Key]
	if !ok {
		r.err = errInput
		return
	}
	var alg func() hash.Hash = sha256.New
	if sig.Algorithm == "sha512" {
		alg = sha512.New
	}
	h := hmac.New(alg, []byte(k))
	io.WriteString(h, r.expand(sig.Message, false))
	mac := h.Sum(nil)
	r.signature = hex.EncodeToString(mac)
	if sig.Encoding == "base64" {
		r.signature = base64.StdEncoding.EncodeToString(mac)
	}
}
func (r *render) request(ctx context.Context, a Action) (*http.Request, error) {
	r.sign(a.Sign)
	address := r.expand(a.URL, true)
	parsed, err := url.Parse(address)
	if err != nil {
		return nil, errInput
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == ".." || segment == "." {
			return nil, errInput
		}
	}
	vals := func(m map[string]string) url.Values {
		v := url.Values{}
		for k, x := range m {
			v.Set(k, r.expand(x, false))
		}
		return v
	}
	var body io.Reader
	var ct string
	if len(a.Form) > 0 {
		body = strings.NewReader(vals(a.Form).Encode())
		ct = "application/x-www-form-urlencoded"
	}
	if a.JSON != nil {
		b, err := json.Marshal(r.jsonValue(a.JSON))
		if err != nil || len(b) > maxOutput {
			return nil, errInput
		}
		body = bytes.NewReader(b)
		ct = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, a.Method, address, body)
	if err != nil {
		return nil, errInput
	}
	req.URL.RawQuery = vals(a.Query).Encode()
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range a.Headers {
		req.Header.Set(k, r.expand(v, false))
	}
	if len(a.Basic) == 2 {
		req.SetBasicAuth(r.expand(a.Basic[0], false), r.expand(a.Basic[1], false))
	}
	if r.err != nil {
		return nil, r.err
	}
	return req, nil
}

// Do not inherit proxy variables or follow redirects with an authenticated request.
var httpClient = &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 65536, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func guarded(data []byte, fields map[string]string) error {
	if len(data) > maxOutput {
		return errOutput
	}
	for _, v := range fields {
		if v == "" {
			continue
		}
		raw := []byte(v)
		q, _ := json.Marshal(v)
		h := hex.EncodeToString(raw)
		// The unpadded encodings also match the corresponding padded forms.
		for _, s := range []string{v, string(q[1 : len(q)-1]), url.QueryEscape(v), url.PathEscape(v), base64.RawStdEncoding.EncodeToString(raw), b64.EncodeToString(raw), h, strings.ToUpper(h)} {
			if len(s) > 0 && bytes.Contains(data, []byte(s)) {
				return errOutput
			}
		}
	}
	return nil
}

// Inspect decoded values as well as the bytes crossing a child process
// boundary, so JSON quoting does not hide a reflected field.
func guardResult(value any, fields map[string]string) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errOutput
	}
	return guarded(data, fields)
}

func call(ctx context.Context, a Action, fields, inputs map[string]string) (any, error) {
	r := render{fields: fields, inputs: inputs}
	return r.call(ctx, a)
}

func (r *render) call(ctx context.Context, a Action) (any, error) {
	req, err := r.request(ctx, a)
	if err != nil {
		return nil, err
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, errors.New("HTTP request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxOutput+1))
	if err != nil || len(data) > maxOutput {
		return nil, errOutput
	}
	var out any
	if len(data) > 0 && json.Unmarshal(data, &out) != nil {
		out = string(data)
	}
	if len(a.Output) > 0 {
		project := func(v any) (map[string]any, error) {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, errOutput
			}
			o := map[string]any{}
			for _, k := range a.Output {
				if y, ok := m[k]; ok {
					o[k] = y
				}
			}
			return o, nil
		}
		if l, ok := out.([]any); ok {
			for i, x := range l {
				l[i], err = project(x)
				if err != nil {
					return nil, err
				}
			}
		} else {
			out, err = project(out)
			if err != nil {
				return nil, err
			}
		}
	}
	safe, _ := json.Marshal(out)
	if err := guarded(safe, r.fields); err != nil {
		return nil, err
	}
	if len(a.Basic) == 2 && bytes.Contains(safe, []byte(strings.TrimPrefix(req.Header.Get("Authorization"), "Basic "))) {
		return nil, errOutput
	}
	return out, nil
}
func (v *Vault) run(key []byte, name string, inputs map[string]string) (any, error) {
	return v.use(Job{Op: "run", Name: name, Values: inputs}, key)
}

func (v *Vault) execute(key []byte, name string, inputs map[string]string, s State, actor Actor) (any, error) {
	if v.isLocked() {
		return nil, locked
	}
	b, ok := s.Actions[name]
	if !ok || b.Approved == "" {
		return nil, errors.New("action not approved")
	}
	if !s.approved(name, b) {
		return nil, errors.New("action or authorization changed; approve again")
	}
	a, _ := parse(b.Source)
	fields, err := s.fields(a.Credential, "managed", key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out any
	switch a.Type {
	case "http":
		out, err = call(ctx, a, fields, inputs)
	case "python":
		out, err = python(ctx, a, fields, inputs)
	case "command":
		out, err = command(ctx, a, fields, inputs)
	}
	if err == nil {
		err = guardResult(out, fields)
	}
	status := "run.ok"
	if err != nil {
		status = "run.failed"
		out = nil
	}
	logErr := v.change(key, func(s *State) error { s.record(status, name); s.attribute(RequestInfo{Actor: actor}, ""); return nil })
	if err == nil && logErr != nil {
		return nil, errors.New("action completed but audit failed; do not repeat blindly")
	}
	return out, err
}
