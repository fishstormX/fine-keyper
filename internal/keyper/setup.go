package keyper

import (
	"errors"
	"slices"
	"time"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/identity"
)

// Setup requests carry public labels only. Rebuild the payload on the service
// so the caller cannot choose the mode or supply values or extra metadata.
func credentialSetup(name string, fields []string) (Job, error) {
	if !identity.ValidName(name) || len(fields) == 0 || len(fields) > 16 {
		return Job{}, identity.ErrInvalidName
	}
	for i, f := range fields {
		if !identity.ValidField(f) || slices.Contains(fields[:i], f) {
			return Job{}, identity.ErrInvalidName
		}
	}
	return Job{Op: "credential.setup", Name: name, Item: managedCredential(name, slices.Clone(fields))}, nil
}

func (s *State) queueSetup(a Actor, permissions Grants, j Job) (RequestInfo, error) {
	if j.Ticket != "" {
		return RequestInfo{}, identity.ErrForbidden
	}
	switch j.Op {
	case "credential.setup":
		mode := permissions["key.add"]
		if (mode == allow || needsReview(mode)) && j.Values == nil {
			proposal, err := credentialSetup(j.Name, j.Item.Fields)
			if err != nil {
				return RequestInfo{}, err
			}
			return s.queue(a, "key.add", proposal)
		}
	case "role.request":
		if permissions[roleAdd] == ask && j.Name == "" && j.RoleGrants == nil && j.Access == nil {
			return s.queue(a, roleAdd, Job{})
		}
	}
	return RequestInfo{}, identity.ErrForbidden
}

type setupPage struct{ fragment, next, fallback string }

var setupPages = map[string]setupPage{
	"role.setup":       {"new-role", "owner_role_setup", ""},
	"role.request":     {"role-request", "owner_role_review", "Start keyper ui and open Pending approvals to review this role request."},
	"credential.setup": {"new-credential", "owner_credential_input", "Enter the credential in the local dashboard under Pending approvals."},
}

func (p setupPage) decision(info RequestInfo, base string) Decision {
	d := Decision{Status: info.Status, Name: info.Name, Ticket: info.ID, Digest: info.Snapshot, Next: p.next}
	if base != "" {
		d.ReviewURL = base + "/#" + p.fragment + "=" + info.ID
	} else {
		d.Message = i18n.T(p.fallback)
	}
	return d
}

// Only launch a page on our own loopback dashboard. Never pass a URL
// supplied by a peer or a ticket payload to the operating system.
func (v *Vault) presentSetup(op string, result any, o clientOptions, launch func(string) bool) (Decision, error) {
	d, err := decodeAs[Decision](result)
	if err != nil {
		return Decision{}, err
	}
	if !validTicketID(d.Ticket) || d.Status != "pending" {
		return Decision{}, stale
	}
	fragment := setupPages[op].fragment
	if fragment == "" {
		return Decision{}, stale
	}
	d.Opened = false
	d.ReviewURL = ""
	ep, running := v.running()
	// Start a dashboard only after a standalone request passed access checks.
	if !running && op != "role.setup" {
		if _, err := v.dashboard([]string{"start", "--no-open"}, clientOptions{terminal: o.terminal}); err == nil {
			ep, running = v.running()
		}
	}
	if running && !v.serviceIdle() && (ep.Control == "" || controlUI(ep, "status") == nil) {
		d.ReviewURL = "http://" + ep.Addr + "/#" + fragment + "=" + d.Ticket
		d.Message = ""
		if !o.noOpen && !o.terminal {
			d.Opened = launch(d.ReviewURL)
		}
	}
	return d, nil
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
	if len(h.setupLinks) >= queueLimit {
		return Decision{}, errors.New("approval queue full")
	}
	info := newRequest(localActor(""), roleAdd, "")
	info.Setup = true
	h.setupLinks[info.ID] = info
	return setupPages["role.setup"].decision(info, "http://"+h.ep.Addr), nil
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
		if !info.pendingAt(time.Now().Unix()) {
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
