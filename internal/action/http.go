package action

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
	"strings"
	"time"
)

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
		r.err = ErrInput
		return ""
	}
	if strings.Contains(template, "{{signature}}") && (r.signature == "" || path) {
		r.err = ErrInput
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
			r.err = ErrInput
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
		r.err = ErrInput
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
		return nil, ErrInput
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == ".." || segment == "." {
			return nil, ErrInput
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
			return nil, ErrInput
		}
		body = bytes.NewReader(b)
		ct = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, a.Method, address, body)
	if err != nil {
		return nil, ErrInput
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
var HTTPClient = &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 65536, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func guarded(data []byte, fields map[string]string) error {
	if len(data) > maxOutput {
		return ErrOutput
	}
	for _, v := range fields {
		if v == "" {
			continue
		}
		raw := []byte(v)
		q, _ := json.Marshal(v)
		h := hex.EncodeToString(raw)
		// The unpadded encodings also match the corresponding padded forms.
		for _, s := range []string{v, string(q[1 : len(q)-1]), url.QueryEscape(v), url.PathEscape(v), base64.RawStdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw), h, strings.ToUpper(h)} {
			if len(s) > 0 && bytes.Contains(data, []byte(s)) {
				return ErrOutput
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
		return ErrOutput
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
	res, err := HTTPClient.Do(req)
	if err != nil {
		return nil, errors.New("HTTP request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxOutput+1))
	if err != nil || len(data) > maxOutput {
		return nil, ErrOutput
	}
	var out any
	if len(data) > 0 && json.Unmarshal(data, &out) != nil {
		out = string(data)
	}
	if len(a.Output) > 0 {
		project := func(v any) (map[string]any, error) {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, ErrOutput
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
		return nil, ErrOutput
	}
	return out, nil
}

// PreviewURL only expands public path parameters, without credentials.
func (a Action) PreviewURL(inputs map[string]string) (string, error) {
	r := render{inputs: inputs}
	address := r.expand(a.URL, true)
	return address, r.err
}
