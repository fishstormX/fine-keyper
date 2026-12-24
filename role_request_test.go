package main

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

func TestRoleLimits(t *testing.T) {
	for _, spec := range []string{
		"default: {role.add: allow}",
		"default: {role.add: ask_no_password}",
		"default: {}\nroles: {agent: {role.add: ask}}",
		"default: {key.use: ask}\nroles: {agent: {key.use: ask_no_password}}",
		"default: {key.use: ask_no_password}\nroles: {agent: {key.use: allow}}",
		"users: {self: {permissions: {role.add: ask}}}",
	} {
		if _, err := parseAccess(spec); err == nil {
			t.Fatal("invalid access accepted", spec)
		}
	}
	cfg, err := parseAccess("default: {key.use: ask}\nroles: {agent: {key.use: deny}}")
	must(t, err)
	// Simulate an older catalog with independent role permissions.
	cfg.Roles["agent"] = Grants{"key.use": allow, "key.delete": ask}
	s := State{Access: cfg}
	rights, err := s.rights(localActor("agent"))
	must(t, err)
	if rights.Permissions["key.use"] != ask || rights.Permissions["key.delete"] != deny {
		t.Fatal("exceeded ceiling")
	}
	cfg.capRoles()
	(*cfg.Default)["key.use"] = allow
	if cfg.Roles["agent"]["key.use"] != ask {
		t.Fatal("revived old grant")
	}
}

func TestRoleTicket(t *testing.T) {
	v, k := setup(t)
	cfg, err := parseAccess("default: {role.add: ask, key.use: ask_no_password}\nroles: {agent: {role.add: ask}, reader: {}}")
	must(t, err)
	must(t, v.change(k[:32], func(s *State) error { s.Access = cfg; return nil }))
	v.reviewBase = "http://127.0.0.1:17861"
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	auth, err := h.unlock(pass)
	must(t, err)
	for _, j := range []Job{{Op: "role.request", Role: "reader"}, {Op: "role.request", Role: "agent", Name: "self"}, {Op: "role.request", Role: "agent", RoleGrants: Grants{"key.use": allow}}, {Op: roleAdd, Name: "self"}} {
		if _, err := h.api(j, "cli"); err == nil {
			t.Fatal("role request bypass")
		}
	}
	submit := func(role string) Decision {
		t.Helper()
		x, err := h.api(Job{Op: "role.request", Role: role}, "cli")
		must(t, err)
		return x.(Decision)
	}
	d := submit("agent")
	if d.Status != "pending" || d.ReviewURL != v.reviewBase+"/#role-request="+d.Ticket || submit("agent").Ticket == d.Ticket {
		t.Fatal("ticket link or separate request identity")
	}
	other := submit("")
	if other.Ticket == d.Ticket {
		t.Fatal("merged different callers")
	}
	inspect, err := h.api(Job{Op: "approval.show", Ticket: d.Ticket}, auth)
	must(t, err)
	view := inspect.(Inspection)
	if !maps.Equal(view.DefaultGrants, *cfg.Default) || view.Mode != ask {
		t.Fatal("missing role preview")
	}
	j := Job{Op: "approval.approve", Ticket: d.Ticket, Updated: view.Snapshot, Name: "child", ConfirmIncrease: true}
	if _, err = h.api(j, auth); !errors.Is(err, passwordRequired) {
		t.Fatal("missing password accepted", err)
	}
	j.Password = pass
	if _, err = h.api(j, "cli"); err == nil {
		t.Fatal("runner approved a role")
	}
	j.ConfirmIncrease = false
	if _, err = h.api(j, auth); err == nil {
		t.Fatal("missing confirmation")
	}
	j.ConfirmIncrease = true
	j.RoleGrants = Grants{"key.use": allow}
	if _, err = h.api(j, auth); err == nil {
		t.Fatal("granted above ceiling")
	}
	j.RoleGrants = nil
	j.Name = "agent"
	if _, err = h.api(j, auth); err == nil {
		t.Fatal("replaced an existing role")
	}
	j.Name = "child"
	_, err = h.api(j, auth)
	must(t, err)
	j.Name = "replay"
	if _, err = h.api(j, auth); !errors.Is(err, stale) {
		t.Fatal("replay")
	}
	if _, err = h.api(Job{Op: "approval.status", Ticket: d.Ticket}, "cli"); !errors.Is(err, stale) {
		t.Fatal("cross-role status")
	}
	x, err := h.api(Job{Op: "approval.status", Role: "agent", Ticket: d.Ticket}, "cli")
	must(t, err)
	if r := x.(RequestInfo); r.Status != "approved" || r.CreatedRole != "child" {
		t.Fatal("missing created role")
	}
	s, _, err := v.read(k[:32])
	must(t, err)
	if !maps.Equal(s.Access.Roles["child"], *cfg.Default) || s.Tickets[other.Ticket].Info.Status != "pending" {
		t.Fatal("inheritance or unrelated ticket invalidation")
	}
	if s.Audit[0].Name != "child" || s.Audit[0].Operation != roleAdd || s.Audit[0].Request != d.Ticket {
		t.Fatal("missing role audit")
	}
	(*s.Access.Default)["key.use"] = deny
	if _, err = s.inspect(s.Tickets[other.Ticket]); !errors.Is(err, stale) {
		t.Fatal("accepted changed default")
	}
}

func TestSessionLifetimeAndIncrease(t *testing.T) {
	v, _ := setup(t)
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	auth, err := h.unlock(pass)
	must(t, err)
	if delta := time.Until(h.browserUntil); delta < 24*time.Hour-time.Minute || delta > 24*time.Hour {
		t.Fatal("unexpected lifetime")
	}
	cfg, err := parseAccess("default: {role.add: ask}")
	must(t, err)
	change := Job{Op: "access.apply", Access: cfg, Updated: accessVersion(nil), Digest: accessVersion(cfg)}
	if _, err = h.api(change, auth); err == nil || !strings.Contains(err.Error(), "increased permissions") {
		t.Fatal("missing expansion check", err)
	}
	change.ConfirmIncrease = true
	_, err = h.api(change, auth)
	must(t, err)
	h.mu.Lock()
	h.browserUntil = time.Now().Add(-time.Second)
	h.mu.Unlock()
	if _, err = h.api(Job{Op: "list"}, auth); err == nil || len(h.manual) > 0 || h.browser != "" {
		t.Fatal("expired browser access")
	}
	if _, err = h.api(Job{Op: "permissions"}, "cli"); err != nil {
		t.Fatal("browser expiry revoked CLI", err)
	}
}
