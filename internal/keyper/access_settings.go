package keyper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/user"
	"time"

	"github.com/fishstormX/fine-keyper/internal/identity"
)

type accessView struct {
	Suggested *Access `json:"suggested,omitempty"`
	Access    *Access `json:"access"`
	Version   string  `json:"version"`
	Current   string  `json:"current"`
	Pending   int     `json:"pending"`
	Revoked   int     `json:"revoked"`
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
	if s.Access != nil && s.Access.Default == nil {
		// Convert only the local caller's effective grants. Never turn
		// another account's permissions or reviewer authority into a role.
		grants := func(role string) Grants {
			g := Grants{}
			if r, err := s.rights(localActor(role)); err == nil {
				for _, op := range operations {
					g[op] = r.Permissions[op]
				}
			}
			return g
		}
		g := grants("")
		view.Suggested = &Access{Default: &g, Roles: map[string]Grants{}}
		u := s.Access.Users[s.Access.IDs[localActor("").ID]]
		for _, role := range u.Roles {
			view.Suggested.Roles[role] = grants(role)
		}
		view.Suggested.capRoles()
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
		return nil, identity.ErrForbidden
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
			return nil, identity.ErrInvalidName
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
			return nil, identity.ErrForbidden
		}
	default:
		return nil, identity.ErrForbidden
	}
	if next != nil && j.Digest != accessVersion(next) {
		return nil, accessChanged
	}
	if !j.ConfirmIncrease && s.increasesAccess(next) {
		return nil, errors.New("Confirm the increased permissions before saving.")
	}
	keys, err := h.browserKeys(j.Password, auth)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.browserValid(auth) || h.v.isLocked() {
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

// Compare effective rights, including the built-in defaults after a reset.
// A new name starts with no grants for purposes of this comparison.
func (s *State) increasesAccess(next *Access) bool {
	after := State{Access: next}
	roles := []string{""}
	if next != nil {
		for name := range next.Roles {
			roles = append(roles, name)
		}
		if next.Default == nil {
			return true
		}
	}
	for _, name := range roles {
		actor := localActor(name)
		old, _ := s.rights(actor)
		current, err := after.rights(actor)
		if err != nil {
			continue
		}
		for _, op := range operations {
			if stricterMode(old.Permissions[op], current.Permissions[op]) != current.Permissions[op] {
				return true
			}
		}
	}
	return false
}
