package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/user"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

func declined(id string) error { return fmt.Errorf("approval rejected (ticket %s)", id) }

// Serialize desktop prompts across direct CLI invocations, the service
// and explicit recovery. No database transaction is held during user input.
func (v *Vault) claimDialog(id string) func() {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 24 {
		return nil
	}
	return lockPrompt(filepath.Join(v.dir, ".prompt-"+id))
}

// Resolve display names only after OS authentication. Authorization and
// audit records continue to use the authenticated UID or Windows SID.
func accountName(id string) string {
	if id == "" {
		return ""
	}
	u, err := user.Current()
	if err != nil || u.Uid != id {
		u, err = user.LookupId(id)
	}
	if err != nil || u.Username == id || strings.IndexFunc(u.Username, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	return u.Username
}

func accountIDLabel(id string, m messages) string {
	kind := "UID"
	if strings.HasPrefix(id, "S-") {
		kind = "SID"
	}
	return m.text("System user ID") + " (" + kind + ")"
}

// Keep user-authored text on one line. The original source remains in
// Details, including when the summary has to shorten a long description.
func summaryLine(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, text)
	if chars := []rune(text); len(chars) > limit {
		return string(chars[:limit]) + "…"
	}
	return text
}

func reviewDescription(text string, m messages) string {
	// Only built-in descriptions are translation keys.
	if m[text] != "" {
		for _, source := range templates() {
			if a, err := parse(source); err == nil && a.Description == text {
				text = m.text(text)
				break
			}
		}
	}
	if text = summaryLine(text, 120); text == "" {
		return m.text("No description. Check the request details.")
	}
	return text
}

func reviewDialog(view Inspection, m messages) dialogRequest {
	r := view.Review
	if r == nil || r.Type != "http" || len(r.Inject) != 0 || r.Digest == "" || r.Problem != "" {
		return dialogRequest{}
	}
	a, err := parse(r.Source)
	if err != nil || a.Type != "http" || a.Name != view.Name || a.plaintext() {
		return dialogRequest{}
	}
	target, err := url.Parse(a.URL)
	if err != nil || target.Scheme != "https" || target.Host == "" {
		return dialogRequest{}
	}
	address := a.URL
	var approve string
	switch view.Op {
	case "action.add":
		approve = m.text("Allow future calls")
	case "key.use":
		approve = m.text("Allow once")
		// Use the same escaping as execution, with public path inputs only.
		// Never populate credentials, headers, query parameters or signatures.
		path := render{inputs: view.Inputs}
		address = path.expand(a.URL, true)
		if path.err != nil {
			return dialogRequest{}
		}
	default:
		return dialogRequest{}
	}
	account := accountName(view.Actor.ID)
	if account == "" {
		account = m.text("Unknown account")
	}
	role := view.Actor.Role
	if role == "" {
		role = m.text("Default role")
	}
	summary := strings.Join([]string{
		fmt.Sprintf(m.text("Requesting role: %s"), account+"."+role),
		fmt.Sprintf(m.text("Action: %s"), a.Name) + "        " + fmt.Sprintf(m.text("Credential: %s"), a.Credential),
		fmt.Sprintf(m.text("Description: %s"), reviewDescription(a.Description, m)),
		fmt.Sprintf(m.text("Request: %s"), a.Method+" "+summaryLine(address, len(target.Host)+160)),
	}, "\n")
	caller := accountIDLabel(view.Actor.ID, m) + "  " + view.Actor.ID
	details := fmt.Sprintf("%s  %s   ·   %s  %s\n%s\n%s\n",
		m.text("System account"), account, m.text("Model role"), role, caller, m.text("This action can send data or make changes."))
	if len(view.Inputs) > 0 {
		inputs, _ := json.MarshalIndent(view.Inputs, "", "  ")
		details += m.text("Inputs") + "\n" + string(inputs) + "\n\n"
	}
	details += fmt.Sprintf("SHA-256  %s\n%s  %s\n\n%s\n%s", r.Digest, m.text("Ticket"), view.ID, m.text("Source"), r.Source)
	return dialogRequest{Title: m.text("Fine Keyper — Allow this call?"), Approve: approve, Summary: summary, Review: details}
}

// Only locally stored tickets are eligible. The decision is never
// taken from an RPC field or from the submitting agent.
func (v *Vault) promptTicket(view Inspection, seconds int, verify func() bool, call reviewCall) (string, error) {
	request := reviewDialog(view, locale())
	if request.Review == "" || v.dialog == nil {
		return "", nil
	}
	limit := promptLimit
	if seconds > 0 && seconds < int(limit/time.Second) {
		limit = time.Duration(seconds) * time.Second
	}
	limit = min(limit, time.Until(time.Unix(view.Expires, 0)))
	if limit <= 0 {
		return "", stale
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	response, err := v.dialog(ctx, request)
	if ctx.Err() != nil {
		return "later", nil
	}
	if err != nil {
		return "", nil
	}
	j := Job{Ticket: view.ID, Updated: view.Snapshot, Digest: view.Review.Digest}
	switch response.Choice {
	case "reject":
		j.Op = "approval.reject"
	case "approve":
		if view.Mode == ask {
			// A separate secure prompt on the owner's desktop. Never read
			// passwords from the caller, the service terminal or an RPC field.
			input, e := v.dialog(ctx, dialogRequest{approvalPassword: true, Prompt: tr("Confirm approval · Vault password") + " · " + view.Name})
			defer clear(input.Values)
			if e != nil || ctx.Err() != nil || input.Choice != "input" || len(input.Values) != 1 || input.Values[0] == "" {
				return "later", nil
			}
			keys, e := v.auth(input.Values[0])
			clear(keys)
			if e != nil {
				return "", e
			}
			j.passwordVerified = true
		}
		if verify != nil && !verify() {
			return "", fmt.Errorf("source file changed during review; ticket %s remains pending", view.ID)
		}
		if ctx.Err() != nil {
			return "later", nil
		}
		j.Op = "approval.approve"
	default:
		return "later", nil
	}
	// Revalidate the original snapshot and current rights in the same
	// optimistic transaction as the decision and audit.
	if _, err = call(j); err != nil {
		return "", err
	}
	return response.Choice, nil
}

const ownerConfirmation = "owner_confirmation"
const ownerPlaintextConfirmation = "owner_plaintext_confirmation"

// Only the explicit requester command offers a terminal handoff. Initial
// submissions retain their usual pending / --wait behavior.
func ownerStep(j Job, d Decision, inject bool) Decision {
	if j.Op == "approval.prompt" {
		d.Next = ownerConfirmation
		if inject {
			d.Next = ownerPlaintextConfirmation
		}
	}
	return d
}

func (v *Vault) promptSubmitted(j Job, key []byte, actor Actor, d Decision) (any, error) {
	release := v.claimDialog(d.Ticket)
	if release == nil {
		return d, nil
	}
	defer release()
	s, _, err := v.read(key)
	if err != nil {
		return nil, err
	}
	t, ok := s.Tickets[d.Ticket]
	if !ok || t.Info.Actor != actor || t.Info.Status != "pending" {
		return d, nil
	}
	rights, err := s.rights(actor)
	mode := rights.Permissions[t.Info.Op]
	// An allowed proposal can still be waiting for destination review.
	// Only an explicit prompt request may bring it to the desktop.
	explicitReview := j.Op == "approval.prompt" && t.Info.Op == "action.add" && mode == allow
	if err != nil || rights.Reviewer || (!needsReview(mode) && !explicitReview) {
		return d, nil
	}
	me := localActor("")
	if me.ID == "" || s.Access != nil && s.Access.Users[s.Access.IDs[me.ID]].Reviewer {
		return d, nil
	}
	if t.Info.Op != "action.add" && t.Info.Op != "key.use" {
		return ownerStep(j, d, false), nil
	}
	a, err := parse(s.Actions[t.Info.Name].Source)
	if err != nil {
		return d, nil
	}
	if j.NoPopup || v.dialog == nil || a.Type != "http" || a.plaintext() {
		return ownerStep(j, d, len(a.Inject) > 0), nil
	}
	view, err := s.inspect(t)
	if err != nil {
		return d, nil
	}
	if j.CheckSource && j.verify == nil {
		return d, nil
	}
	choice, err := v.promptTicket(view, j.PromptSeconds, j.verify, func(decision Job) (any, error) {
		return v.useAs(decision, key, me, true)
	})
	if err != nil {
		return nil, err
	}
	switch choice {
	case "":
		// The helper could not open a window. Closing a displayed dialog
		// or letting it time out is "later" and must not prompt again.
		return ownerStep(j, d, false), nil
	case "reject":
		return nil, declined(d.Ticket)
	case "approve":
		if j.Op == "run" {
			// The original actor spends the single-use grant, not the reviewer.
			j.Ticket = d.Ticket
			return v.useAs(j, key, actor, false)
		}
		d.Status = "approved"
	case "later":
		d.Prompted = true
	}
	return d, nil
}

// Optional one-shot recovery. Never start a watcher implicitly.
func (v *Vault) recoverPrompts(call reviewCall) (any, error) {
	if v.dialog == nil {
		return nil, errors.New("native dialogs disabled; use approvals list or watch")
	}
	data, err := call(Job{Op: "approval.list"})
	if err != nil {
		return nil, err
	}
	items, err := decodeAs[[]RequestInfo](data)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, item := range items {
		if item.Op != "key.use" && item.Op != "action.add" {
			continue
		}
		release := v.claimDialog(item.ID)
		if release == nil {
			continue
		}
		data, err := call(Job{Op: "approval.show", Ticket: item.ID})
		if err == nil {
			if view, e := decodeAs[Inspection](data); e == nil {
				choice, e := v.promptTicket(view, 0, nil, call)
				if e != nil {
					release()
					return nil, e
				}
				if choice != "" {
					out[item.ID] = choice
				}
			}
		}
		release()
	}
	return out, nil
}
