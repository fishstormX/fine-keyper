package keyper

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

type wireReply struct {
	Check bool            `json:"check,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// One request per connection. The caller never supplies an OS id, a
// password or an owner flag. Authenticate the connection after reading
// (Windows identifies the token attached to the last pipe message).
func (h *serviceHost) servePeer(c net.Conn) {
	defer c.Close()
	if !h.jobs.TryRLock() {
		return
	}
	defer h.jobs.RUnlock()
	c.SetDeadline(time.Now().Add(80*time.Second + native.PromptLimit))
	var j Job
	dec := json.NewDecoder(io.LimitReader(c, 2<<20))
	if dec.Decode(&j) != nil || j.Password != "" || !clientOperation(j.Op) {
		return
	}
	if j.CheckSource {
		j.verify = sourceVerifier(dec, c, nil)
	}
	id, err := identity.PeerID(c)
	var result any
	if err == nil && id != "" {
		key := h.active()
		defer clear(key)
		result, err = h.v.useAs(j, key, Actor{ID: id, Role: j.Role}, false)
	} else {
		err = identity.ErrForbidden
	}
	writeReply(c, result, err)
}

// The desktop service never opens an agent-supplied path. After a positive
// human decision the submitting CLI can veto it if its input file changed.
// A client response alone can never grant approval.
func sourceVerifier(dec *json.Decoder, w io.Writer, flush func() error) func() bool {
	return func() bool {
		if json.NewEncoder(w).Encode(wireReply{Check: true}) != nil || flush != nil && flush() != nil {
			return false
		}
		var unchanged bool
		return dec.Decode(&unchanged) == nil && unchanged
	}
}

func writeReply(c io.Writer, result any, err error) {
	var reply wireReply
	if err == nil {
		reply.Data, err = json.Marshal(result)
	}
	if err != nil {
		reply.Error = err.Error()
	}
	json.NewEncoder(c).Encode(reply)
}

func (h *serviceHost) peers(l net.Listener) {
	gate := make(chan struct{}, 12)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case gate <- struct{}{}:
			go func() { defer func() { <-gate }(); h.servePeer(c) }()
		default:
			c.Close()
		}
	}
}

func socketCall(path string, j Job) (any, error) {
	if !clientOperation(j.Op) || j.Password != "" {
		return nil, identity.ErrForbidden
	}
	c, err := identity.Connect(path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(85*time.Second + native.PromptLimit))
	if err = json.NewEncoder(c).Encode(j); err != nil {
		return nil, err
	}
	return readReply(c, c, j.verify)
}

func readReply(input io.Reader, output io.Writer, verify func() bool) (any, error) {
	dec := json.NewDecoder(io.LimitReader(input, 16<<20))
	var r wireReply
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if r.Check {
		if verify == nil {
			return nil, stale
		}
		if err := json.NewEncoder(output).Encode(verify()); err != nil {
			return nil, err
		}
		r = wireReply{}
		if err := dec.Decode(&r); err != nil {
			return nil, err
		}
	}
	if r.Error == locked.Error() {
		return nil, locked
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	var data any
	err := json.Unmarshal(r.Data, &data)
	return data, err
}

func (v *Vault) local(j Job) (any, error) {
	j.Role = v.role
	j.NoPopup = v.dialog == nil
	j.CheckSource = !j.NoPopup && j.verify != nil
	if v.remote {
		return socketCall(v.socket, j)
	}
	data, err := v.dispatch(j)
	if j.Op == "action.request" && j.Role == "" && errors.Is(err, locked) && !v.configured() {
		return v.enqueue(j.Source)
	}
	return data, err
}

func (v *Vault) dispatch(j Job) (any, error) {
	if e, ok := v.running(); ok && j.Op != "review" {
		// CLI RPC never transports a password or accepts administrative writes.
		if j.Password != "" || !clientOperation(j.Op) && j.Op != "lock" && j.Op != "role.setup" {
			return nil, locked
		}
		if j.Role != "" || j.Ticket != "" {
			j.Op = "scoped." + j.Op
		}
		// Older services read a complete request before replying. Do not
		// open a duplex stream until the service advertises support.
		j.CheckSource = j.CheckSource && e.SourceCheck
		b, _ := json.Marshal(j)
		var body io.Reader = bytes.NewReader(b)
		var check *io.PipeWriter
		if j.CheckSource {
			r, w := io.Pipe()
			defer w.Close()
			check = w
			body = io.MultiReader(body, r)
		}
		req, _ := http.NewRequest("POST", "http://"+e.Addr+"/api", body)
		if check != nil {
			req.Header.Set("Keyper-Source-Check", "1")
		}
		req.Header.Set("Authorization", "Bearer "+e.Token)
		req.Header.Set("Content-Type", "application/json")
		c := http.Client{Timeout: 85*time.Second + native.PromptLimit, Transport: &http.Transport{}, CheckRedirect: action.HTTPClient.CheckRedirect}
		res, err := c.Do(req)
		if err != nil {
			return nil, errors.New("local service unavailable")
		}
		defer res.Body.Close()
		if check != nil && res.StatusCode == http.StatusOK {
			return readReply(res.Body, check, j.verify)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		if res.StatusCode != 200 {
			var fail struct{ Error string }
			json.Unmarshal(raw, &fail)
			if fail.Error == "" || fail.Error == locked.Error() {
				return nil, locked
			}
			return nil, errors.New(fail.Error)
		}
		var data any
		err = json.Unmarshal(raw, &data)
		return data, err
	}
	if j.Op == "lock" {
		_, err := v.db.Exec("UPDATE vault SET locked=1")
		return nil, err
	}
	k, err := v.auto()
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return v.use(j, k)
}

// A password login can unlock both compartments for the browser. A
// CLI service token or a keyring unlock never gets this session key.
