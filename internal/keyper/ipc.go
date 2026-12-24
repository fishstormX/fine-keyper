package keyper

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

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
