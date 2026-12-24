package keyper

import (
	"slices"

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
