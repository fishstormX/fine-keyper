package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/user"
	"time"
)

type accessView struct {
	Access  *Access `json:"access"`
	Version string  `json:"version"`
	Current string  `json:"current"`
	Pending int     `json:"pending"`
	Revoked int     `json:"revoked"`
}

func accessVersion(c *Access) string {
	raw, _ := json.Marshal(c)
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
func (s *State) accessView() accessView {
	view := accessView{Access: s.Access, Version: accessVersion(s.Access)}
	if u, err := user.Current(); err == nil {
		view.Current = u.Username
	}
	now := time.Now().Unix()
	for _, t := range s.Tickets {
		if t.Info.Expires > now && (t.Info.Status == "pending" || t.Info.Op == "key.use" && t.Info.Status == "approved") {
			view.Pending++
		}
	}
	for _, b := range s.Actions {
		if b.Rule != "" {
			view.Revoked++
		}
	}
	return view
}

var accessChanged = errors.New("access settings changed; reload and review again")

// Called after browser authentication only. Bind confirmation both to the
// original settings and to the resolved identities shown in the preview.
func (h *serviceHost) accessSettings(j Job, key []byte, auth string) (any, error) {
	if j.Role != "" || j.Ticket != "" {
		return nil, forbidden
	}
	s, _, err := h.v.read(key)
	if err != nil {
		return nil, err
	}
	if j.Op == "access.show" {
		return s.accessView(), nil
	}
	if j.Updated != accessVersion(s.Access) {
		return nil, accessChanged
	}
	var next *Access
	switch j.Op {
	case "access.preview", "access.apply":
		if j.Access == nil {
			return nil, invalid
		}
		next, err = resolveAccess(*j.Access)
		if err != nil {
			return nil, err
		}
		if j.Op == "access.preview" {
			view := s.accessView()
			view.Access = next
			view.Version = accessVersion(next)
			return view, nil
		}
	case "access.reset":
		if s.Access == nil || j.Access != nil || j.Confirm != "reset" {
			return nil, forbidden
		}
	default:
		return nil, forbidden
	}
	if next != nil && j.Digest != accessVersion(next) {
		return nil, accessChanged
	}
	keys, err := h.v.auth(j.Password)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !equal(h.browser, auth) || h.v.isLocked() {
		return nil, locked
	}
	var result accessView
	err = h.v.change(keys[:32], func(current *State) error {
		if j.Updated != accessVersion(current.Access) {
			return accessChanged
		}
		current.replaceAccess(next)
		result = current.accessView()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
