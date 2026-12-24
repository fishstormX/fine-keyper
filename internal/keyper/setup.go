package keyper

import (
	"encoding/hex"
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
	return Job{Op: "credential.setup", Name: name, Item: Credential{Name: name, Mode: "managed", Group: "default", Fields: slices.Clone(fields)}}, nil
}

func (v *Vault) credentialDecision(info RequestInfo) Decision {
	d := Decision{Status: info.Status, Name: info.Name, Ticket: info.ID, Digest: info.Snapshot, Next: "owner_credential_input"}
	if v.reviewBase != "" {
		d.ReviewURL = v.reviewBase + "/#new-credential=" + info.ID
	} else {
		d.Message = i18n.T("Enter the credential in the local dashboard under Pending approvals.")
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
	if _, err := hex.DecodeString(d.Ticket); err != nil || len(d.Ticket) != 24 || d.Status != "pending" {
		return Decision{}, stale
	}
	fragment := map[string]string{"role.setup": "new-role", "role.request": "role-request", "credential.setup": "new-credential"}[op]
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

func (v *Vault) roleDecision(info RequestInfo) Decision {
	d := Decision{Ticket: info.ID, Status: info.Status, Digest: info.Snapshot, Next: "owner_role_review"}
	if v.reviewBase != "" {
		d.ReviewURL = v.reviewBase + "/#role-request=" + info.ID
	} else {
		d.Message = i18n.T("Start keyper ui and open Pending approvals to review this role request.")
	}
	return d
}
