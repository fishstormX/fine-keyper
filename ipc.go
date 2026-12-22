package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

type wireReply struct {
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// One request per connection. The caller never supplies an OS id, a
// password or an owner flag. Authenticate the connection after reading
// (Windows identifies the token attached to the last pipe message).
func (h *serviceHost) servePeer(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(80 * time.Second))
	var j Job
	if json.NewDecoder(io.LimitReader(c, 2<<20)).Decode(&j) != nil || j.Password != "" || !clientOperation(j.Op) {
		return
	}
	id, err := peerID(c)
	var result any
	if err == nil && id != "" {
		key := h.active()
		defer clear(key)
		result, err = h.v.useAs(j, key, Actor{ID: id, Role: j.Role}, false)
	} else {
		err = forbidden
	}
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
		return nil, forbidden
	}
	c, err := connectPeer(path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(85 * time.Second))
	if err = json.NewEncoder(c).Encode(j); err != nil {
		return nil, err
	}
	var r wireReply
	if err = json.NewDecoder(io.LimitReader(c, 16<<20)).Decode(&r); err != nil {
		return nil, err
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	var data any
	err = json.Unmarshal(r.Data, &data)
	return data, err
}
