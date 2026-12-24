package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

type Ticket struct {
	Info    RequestInfo
	Payload Job // stored only in the encrypted state, never returned to callers
}

type RequestInfo struct {
	OwnerInput  bool   `json:"ownerInput,omitempty"`
	Setup       bool   `json:"setup,omitempty"`
	CreatedRole string `json:"createdRole,omitempty"`
	Mode        string `json:"mode,omitempty"`
	ID          string `json:"id"`
	Actor       Actor  `json:"actor"`
	Op          string `json:"op"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Expires     int64  `json:"expires"`
	Snapshot    string `json:"snapshot"`
}

type Inspection struct {
	EnableAccess    bool        `json:"enableAccess,omitempty"`
	RequesterGrants Grants      `json:"requesterGrants,omitempty"`
	DefaultGrants   Grants      `json:"defaultGrants,omitempty"`
	Item            *Credential `json:"item,omitempty"`
	RequestInfo
	Review *Review           `json:"review,omitempty"`
	Inputs map[string]string `json:"inputs,omitempty"`
	Fields []string          `json:"fields,omitempty"`
}

var stale = errors.New("request unavailable, expired or changed; submit a fresh request")

func (s *State) trace(event string, info RequestInfo, reviewer string) {
	s.auditAction(event, info.Name, "", info.Snapshot)
	s.attribute(info, reviewer)
}
func (s *State) attribute(info RequestInfo, reviewer string) {
	s.Audit[0].Operation = info.Op
	s.Audit[0].Subject = info.Actor.ID
	s.Audit[0].Role = info.Actor.Role
	s.Audit[0].Reviewer = reviewer
	s.Audit[0].Request = info.ID
}

func (s *State) snapshot(op, name string, j Job) (string, error) {
	var value any
	switch op {
	case roleAdd:
		if s.Access != nil && s.Access.Default == nil {
			return "", forbidden
		}
		value = s.roleDefaults()
	case "key.use", "action.add", "action.delete", "action.disable":
		b, ok := s.Actions[name]
		if !ok {
			return "", errAction
		}
		a, err := parse(b.Source)
		if err != nil {
			return "", err
		}
		if op == "key.use" && !s.approved(name, b) {
			return "", errors.New("action not approved or changed")
		}
		value = []any{b, s.Items[a.Credential].Updated, j.Values}
	default:
		e, ok := s.Items[name]
		if ok == (op == "key.add") || ok && e.Mode != "managed" {
			return "", errors.New("expected a new or existing managed credential for this operation")
		}
		// No hashes of new secret values in audit or review output.
		value = []any{e.Updated, j.Item}
	}
	raw, err := json.Marshal([]any{op, name, value})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// Only metadata survives expiry. Do not retain proposed values, inputs or
// executable payloads in the history. History never consumes live capacity.
func (s *State) expire(now int64) {
	changed := false
	for id, t := range s.Tickets {
		i := t.Info
		if i.Expires > now {
			continue
		}
		delete(s.Tickets, id)
		if i.Status == "pending" || i.Status == "approved" && i.Op == "key.use" {
			i.Status = "expired"
			s.Expired = append(s.Expired, i)
			changed = true
		}
	}
	if changed {
		sort.Slice(s.Expired, func(i, j int) bool { return s.Expired[i].Expires > s.Expired[j].Expires })
		if len(s.Expired) > 128 {
			s.Expired = s.Expired[:128]
		}
	}
}

func (s *State) queue(a Actor, op string, j Job) (RequestInfo, error) {
	info := RequestInfo{ID: hex.EncodeToString(random(12)), Actor: a, Op: op, Name: j.Name, Status: "pending", Expires: time.Now().Unix() + 900}
	info.OwnerInput = op == "key.add" && j.Op == "credential.setup"
	return s.enqueueTicket(info, j)
}

func (s *State) enqueueTicket(info RequestInfo, j Job) (RequestInfo, error) {
	op := info.Op
	fp, err := s.snapshot(op, j.Name, j)
	if err != nil {
		return RequestInfo{}, err
	}
	now := time.Now().Unix()
	if s.Tickets == nil {
		s.Tickets = map[string]Ticket{}
	}
	s.expire(now)
	for _, t := range s.Tickets {
		if op == "action.add" && t.Info.Op == op && t.Info.Name == j.Name && t.Info.Status == "pending" && t.Info.Snapshot == fp {
			return t.Info, nil
		}
	}
	if len(s.Tickets) >= 256 {
		return RequestInfo{}, errors.New("approval queue full")
	}
	info.Snapshot = fp
	s.Tickets[info.ID] = Ticket{Info: info, Payload: j}
	s.trace("approval.pending", info, "")
	return info, nil
}

// Derive presentation metadata from the vault, including for tickets
// created before the four-level permissions model. Never trust client modes.
func (s *State) reviewInfo(info RequestInfo) RequestInfo {
	info.Mode = ""
	if info.Setup {
		info.Mode = ask
	} else if s.Access != nil {
		if r, err := s.rights(info.Actor); err == nil {
			info.Mode = r.Permissions[info.Op]
		}
	}
	return info
}

var passwordRequired = errors.New("this approval requires the owner's vault password")

func (s *State) inspect(t Ticket) (Inspection, error) {
	info := t.Info
	out := Inspection{RequestInfo: s.reviewInfo(info)}
	if info.Expires <= time.Now().Unix() || info.Status != "pending" {
		return out, stale
	}
	fp, err := s.snapshot(info.Op, info.Name, t.Payload)
	if err != nil || fp != info.Snapshot {
		return out, stale
	}
	switch info.Op {
	case roleAdd:
		out.DefaultGrants = s.roleDefaults()
		if info.Setup {
			if !s.canSetupRole(info.Actor) {
				return out, forbidden
			}
			out.EnableAccess = s.Access == nil
			break
		}
		rights, err := s.rights(info.Actor)
		if err != nil || rights.Permissions[roleAdd] != ask {
			return out, forbidden
		}
		out.RequesterGrants = rights.Permissions
	case "action.add", "key.use":
		r, err := s.review(info.Name, s.Actions[info.Name].Source)
		if err != nil {
			return out, err
		}
		out.Review = &r
		if info.Op == "key.use" {
			out.Inputs = t.Payload.Values
		}
	case "key.add", "key.update":
		out.Item = &t.Payload.Item
		if info.OwnerInput {
			out.Fields = t.Payload.Item.Fields
			break
		}
		for k := range t.Payload.Values {
			out.Fields = append(out.Fields, k)
		}
		sort.Strings(out.Fields)
	}
	return out, nil
}

func (s *State) cancelProposals(name string) {
	for _, t := range s.Tickets {
		if t.Info.Op == "action.add" && t.Info.Name == name && t.Info.Status == "pending" {
			s.finish(t, "rejected", "owner")
		}
	}
}

func (s *State) finish(t Ticket, status, reviewer string) RequestInfo {
	t.Info.Status = status
	if status != "approved" || t.Info.Op != "key.use" {
		t.Payload = Job{}
	}
	s.Tickets[t.Info.ID] = t
	s.trace("approval."+status, t.Info, reviewer)
	return t.Info
}

func (s *State) decide(j Job, who string, owner bool, key []byte) (RequestInfo, error) {
	t, ok := s.Tickets[j.Ticket]
	info := t.Info
	if !ok || info.Status != "pending" || info.Expires <= time.Now().Unix() {
		return info, stale
	}
	if !owner && who == info.Actor.ID {
		return info, forbidden
	}
	if j.Op == "approval.reject" {
		if info.Op == "action.add" {
			if fp, err := s.snapshot(info.Op, info.Name, t.Payload); err == nil && fp == info.Snapshot {
				delete(s.Actions, info.Name)
			}
		}
		return s.finish(t, "rejected", who), nil
	}
	if j.Op != "approval.approve" || j.Updated != info.Snapshot {
		return info, stale
	}
	view, err := s.inspect(t)
	if err != nil {
		return info, err
	}
	if info.Setup {
		if info.Op != roleAdd || !owner || !j.passwordVerified {
			return info, passwordRequired
		}
		if s.Access == nil {
			grants := builtInGrants()
			// Only an explicit owner choice on the initial setup form can
			// enable password-gated additions on the default role.
			if j.RoleGrants["key.add"] == ask {
				grants["key.add"] = ask
			}
			cfg, e := resolveAccess(Access{Default: &grants})
			if e != nil {
				return info, e
			}
			pending := s.Tickets
			s.replaceAccess(cfg)
			s.Tickets = map[string]Ticket{}
			for id, old := range pending {
				if old.Info.Setup {
					s.Tickets[id] = old
				}
			}
		}
		return s.finishRole(t, j, who)
	}
	rights, err := s.rights(info.Actor)
	if err != nil || rights.Permissions[info.Op] == deny {
		return info, forbidden
	}
	if rights.Permissions[info.Op] == ask && (!owner || !j.passwordVerified) {
		return info, passwordRequired
	}
	if info.OwnerInput {
		if !owner || !j.browserInput || info.Op != "key.add" || t.Payload.Op != "credential.setup" {
			return info, forbidden
		}
		if len(j.Values) != len(view.Fields) {
			return info, errInput
		}
		for _, field := range view.Fields {
			if j.Values[field] == "" {
				return info, errInput
			}
		}
		if err := s.put(t.Payload.Item, j.Values, key, false); err != nil {
			return info, err
		}
		return s.finish(t, "approved", who), nil
	}
	switch info.Op {
	case roleAdd:
		if !owner || !j.passwordVerified || rights.Permissions[roleAdd] != ask {
			return info, forbidden
		}
		return s.finishRole(t, j, who)
	case "key.use":
		if view.Review.Type != "http" && (j.Confirm != info.Name || len(view.Review.Inject) > 0 && !j.AllowPlaintext) {
			return info, forbidden
		}
		if j.Digest != view.Review.Digest {
			return info, stale
		}
	case "action.add":
		if j.Digest != view.Review.Digest {
			return info, stale
		}
		err = s.approve(Job{Op: "action.approve", Name: info.Name, Digest: j.Digest, Updated: view.Review.Updated, Confirm: j.Confirm, AllowPlaintext: j.AllowPlaintext})
	default:
		err = s.applyOperation(info.Op, t.Payload, key)
	}
	if err != nil {
		return info, err
	}
	return s.finish(t, "approved", who), nil
}

func (s *State) finishRole(t Ticket, j Job, who string) (RequestInfo, error) {
	if err := s.Access.createRole(j.Name, j.RoleGrants); err != nil {
		return t.Info, err
	}
	t.Info.CreatedRole = j.Name
	t.Info.Name = j.Name
	return s.finish(t, "approved", who), nil
}

func (s *State) activeRequests(now int64) []RequestInfo {
	items := []RequestInfo{}
	for _, t := range s.Tickets {
		if t.Info.Expires > now && t.Info.Status == "pending" {
			items = append(items, s.reviewInfo(t.Info))
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Expires < items[j].Expires })
	return items
}

func (s *State) approvalRead(j Job, a Actor, reviewer bool) (any, error) {
	t, ok := s.Tickets[j.Ticket]
	now := time.Now().Unix()
	if j.Op == "approval.status" {
		for _, info := range s.Expired {
			if info.ID == j.Ticket && info.Actor == a {
				return info, nil
			}
		}
		if !ok || t.Info.Actor != a || t.Info.Expires <= now {
			return nil, stale
		}
		return s.reviewInfo(t.Info), nil
	}
	if !reviewer {
		return nil, forbidden
	}
	if j.Op == "approval.list" {
		return s.activeRequests(now), nil
	}
	if !ok || j.Op != "approval.show" {
		return nil, stale
	}
	return s.inspect(t)
}

func (s *State) applyOperation(op string, j Job, key []byte) error {
	if op == "action.delete" || op == "action.disable" {
		return s.action(Job{Op: op, Name: j.Name})
	}
	if op == "key.add" || op == "key.update" {
		return s.put(j.Item, j.Values, key, op == "key.update")
	}
	if op != "key.delete" && op != "key.enable" && op != "key.disable" {
		return forbidden
	}
	return s.changeCredential(strings.TrimPrefix(op, "key."), j.Name)
}

func (s *State) changeCredential(op, name string) error {
	e, ok := s.Items[name]
	if !ok {
		return errors.New("unknown credential")
	}
	if op == "delete" {
		delete(s.Items, name)
		s.revoke(name)
	} else {
		e.Disabled = op == "disable"
		e.Updated = time.Now().UTC().Format(time.RFC3339Nano)
		s.Items[name] = e
		if e.Disabled {
			s.revoke(name)
		}
	}
	s.record(op, name)
	return nil
}

func (s *State) proposal(a Actor, r Rights, src string) (Decision, error) {
	x, err := parse(src)
	if err != nil {
		return Decision{}, err
	}
	mode := r.Permissions["action.add"]
	if mode == deny {
		return Decision{}, forbidden
	}
	_, exists := s.Actions[x.Name]
	d, err := s.request(x, src, !r.Configured || mode == allow)
	if err != nil {
		return d, err
	}
	if !exists {
		s.attribute(RequestInfo{Actor: a, Op: "action.add"}, "")
	}
	if d.Status == "pending" && s.Actions[x.Name].Requested {
		info, err := s.queue(a, "action.add", Job{Name: x.Name})
		if err != nil {
			return d, err
		}
		if info.Actor == a {
			d.Ticket = info.ID
		}
	}
	return d, nil
}

func (s *State) consume(a Actor, j Job, fp string) error {
	t, ok := s.Tickets[j.Ticket]
	i := t.Info
	if !ok || i.Status != "approved" || i.Actor != a || i.Op != "key.use" || i.Name != j.Name || i.Expires <= time.Now().Unix() || i.Snapshot != fp {
		return stale
	}
	s.finish(t, "consumed", "")
	return nil
}

func (v *Vault) perform(j Job, key []byte, a Actor, owner bool) (any, error) {
	var result any
	var execution *State
	err := v.change(key, func(s *State) error {
		execution = nil
		result = nil
		rights, err := s.rights(a)
		if owner && strings.HasPrefix(j.Op, "approval.") {
			rights.Reviewer = true
		} else if err != nil {
			return err
		}
		switch j.Op {
		case "approval.approve", "approval.reject":
			if !rights.Reviewer {
				return forbidden
			}
			result, err = s.decide(j, a.ID, owner, key)
			return err
		case "credential.setup":
			mode := rights.Permissions["key.add"]
			if (mode != allow && !needsReview(mode)) || j.Values != nil || j.Ticket != "" {
				return forbidden
			}
			proposal, e := credentialSetup(j.Name, j.Item.Fields)
			if e != nil {
				return e
			}
			info, e := s.queue(a, "key.add", proposal)
			if e != nil {
				return e
			}
			result = v.credentialDecision(info)
			return nil
		case "role.request":
			if rights.Permissions[roleAdd] != ask || j.Name != "" || j.RoleGrants != nil || j.Access != nil || j.Ticket != "" {
				return forbidden
			}
			info, e := s.queue(a, roleAdd, Job{})
			if e != nil {
				return e
			}
			result = v.roleDecision(info)
			return nil
		case "action.request":
			result, err = s.proposal(a, rights, j.Source)
			return err

		}
		op := j.Op
		if op == "run" {
			op = "key.use"
		}
		if !slices.Contains(operations, op) || op == "action.add" || op == roleAdd || !validName.MatchString(j.Name) {
			return forbidden
		}
		mode := rights.Permissions[op]
		if mode != allow && !needsReview(mode) {
			return fmt.Errorf("%w: %s", forbidden, op)
		}
		if op == "key.add" || op == "key.update" {
			if op == "key.update" {
				j.Item.Disabled = s.Items[j.Name].Disabled
			} else {
				j.Item.Disabled = false
			}
			if j.Item.Mode != "managed" || j.Item.Name != j.Name || len(j.Values) == 0 {
				return forbidden
			}
			for k, v := range j.Values {
				if !fieldName.MatchString(k) || v == "" {
					return errInput
				}
			}
		}
		fp, err := s.snapshot(op, j.Name, j)
		if err != nil {
			return err
		}
		if j.Ticket != "" {
			if op != "key.use" || !needsReview(mode) {
				return stale
			}
			if err = s.consume(a, j, fp); err != nil {
				return err
			}
		} else if needsReview(mode) {
			info, err := s.queue(a, op, Job{Name: j.Name, Item: j.Item, Values: j.Values})
			if err != nil {
				return err
			}
			result = Decision{Status: "pending", Name: j.Name, Ticket: info.ID, Digest: fp}
			return nil
		}
		if op == "key.use" {
			execution = s
			return nil
		}
		if err = s.applyOperation(op, j, key); err != nil {
			return err
		}
		s.trace("access.allowed", RequestInfo{Actor: a, Name: j.Name, Op: op, Snapshot: fp}, "")
		result = map[string]bool{"ok": true}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if execution != nil {
		return v.execute(key, j.Name, j.Values, *execution, a)
	}
	if d, ok := result.(Decision); ok && d.Status == "pending" && d.Ticket != "" && !j.NoPopup && v.dialog != nil && (j.Op == "action.request" || j.Op == "run") {
		return v.promptSubmitted(j, key, a, d)
	}
	return result, nil
}
