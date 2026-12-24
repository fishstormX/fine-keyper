package keyper

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fishstormX/fine-keyper/internal/identity"
)

const roleAdd = "role.add"

var errRoleMode = errors.New("role.add requires default-based access and only accepts deny or ask")

func withinDefault(role string, grants, ceiling Grants) error {
	for op, mode := range grants {
		if !slices.Contains(operations, op) || mode != stricterMode(ceiling[op], mode) {
			return fmt.Errorf("permission exceeds default or is invalid: %s", role+" · "+op)
		}
	}
	return nil
}

// Older configurations could grant named roles more than default. Reduce
// them on read so a future increase of default cannot revive old grants.
func (c *Access) capRoles() {
	if c == nil || c.Default == nil {
		return
	}
	for _, grants := range c.Roles {
		for op, mode := range grants {
			grants[op] = stricterMode((*c.Default)[op], mode)
		}
	}
}

// Called only inside an authenticated owner decision. Adding a new name
// does not replace existing grants or discard unrelated pending tickets.
func (c *Access) createRole(name string, grants Grants) error {
	if c == nil || c.Default == nil {
		return identity.ErrForbidden
	}
	if !identity.ValidName(name) {
		return identity.ErrInvalidName
	}
	if _, exists := c.Roles[name]; exists || strings.EqualFold(name, "default") {
		return errors.New("choose a unique name")
	}
	if grants == nil {
		grants = *c.Default
	}
	if err := withinDefault(name, grants, *c.Default); err != nil {
		return err
	}
	if c.Roles == nil {
		c.Roles = map[string]Grants{}
	}
	c.Roles[name] = maps.Clone(grants)
	return nil
}

// A local agent without an assigned role can hand the owner a blank form.
// Until the owner opens it, only a short-lived correlation ID exists. This
// works before login without reading the vault or selecting a default role.
func (h *serviceHost) setupLink(j Job) (Decision, error) {
	if j.Role != "" || j.Ticket != "" || j.Name != "" || j.RoleGrants != nil || j.Access != nil || !loopbackAddress(h.ep.Addr) {
		return Decision{}, identity.ErrForbidden
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.key) == 32 && !h.v.isLocked() {
		s, _, err := h.v.read(h.key)
		if err != nil {
			return Decision{}, err
		}
		if !s.canSetupRole(localActor("")) {
			return Decision{}, identity.ErrForbidden
		}
	}
	now := time.Now().Unix()
	if h.setupLinks == nil {
		h.setupLinks = make(map[string]RequestInfo)
	}
	for id, link := range h.setupLinks {
		if link.Expires <= now {
			delete(h.setupLinks, id)
		}
	}
	if len(h.setupLinks) >= 256 {
		return Decision{}, errors.New("approval queue full")
	}
	id := hex.EncodeToString(random(12))
	h.setupLinks[id] = RequestInfo{ID: id, Actor: localActor(""), Op: roleAdd, Setup: true, Status: "pending", Expires: now + 900}
	return Decision{Ticket: id, Status: "pending", Next: "owner_role_setup", ReviewURL: "http://" + h.ep.Addr + "/#new-role=" + id}, nil
}

func (s *State) canSetupRole(a Actor) bool {
	if a.ID == "" || a != localActor("") {
		return false
	}
	if s.Access == nil {
		return true
	}
	if s.Access.Default == nil || s.Access.IDs[a.ID] != "self" {
		return false
	}
	// An omitted grant still denies delegated role.request. A deliberate
	// refusal on the default role also blocks the initial setup link.
	mode, listed := (*s.Access.Default)[roleAdd]
	return !listed || mode == ask
}

func (s *State) roleDefaults() Grants {
	if s.Access == nil {
		proposed := builtInGrants()
		proposed["key.add"] = ask
		return proposed
	}
	return *s.Access.Default
}

// Only a signed-in browser can bind the link to a review. Reopening a link
// reuses the stored snapshot and never extends the original deadline.
func (h *serviceHost) openSetup(id string, key []byte, auth string) (Inspection, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.browserValid(auth) || h.v.isLocked() {
		return Inspection{}, locked
	}
	info, issued := h.setupLinks[id]
	if !issued {
		s, _, err := h.v.read(key)
		if err != nil {
			return Inspection{}, err
		}
		t, ok := s.Tickets[id]
		if !ok || !t.Info.Setup {
			return Inspection{}, stale
		}
		return s.inspect(t)
	}
	var view Inspection
	err := h.v.change(key, func(s *State) error {
		if info.Status != "pending" || time.Now().Unix() >= info.Expires {
			return stale
		}
		if !s.canSetupRole(info.Actor) {
			return identity.ErrForbidden
		}
		if _, exists := s.Tickets[id]; exists {
			return stale
		}
		_, err := s.enqueueTicket(info, Job{})
		if err != nil {
			return err
		}
		view, err = s.inspect(s.Tickets[id])
		return err
	})
	if err == nil {
		delete(h.setupLinks, id)
	} else if errors.Is(err, identity.ErrForbidden) {
		info.Status = "rejected"
		h.setupLinks[id] = info
	}
	return view, err
}
