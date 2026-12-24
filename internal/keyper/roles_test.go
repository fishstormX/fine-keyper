package keyper

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/internal/identity"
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

func TestLocalRoleSetup(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, ep: endpoint{Token: "client", Addr: "127.0.0.1:17861"}}
	must(t, h.lock())
	issue := func() Decision {
		t.Helper()
		d, e := h.api(Job{Op: "role.setup"}, "client")
		must(t, e)
		return d.(Decision)
	}
	for _, j := range []Job{{Op: "role.setup", Role: "agent"}, {Op: "role.setup", Name: "injected"}, {Op: "role.setup", RoleGrants: Grants{"key.use": allow}}} {
		if _, e := h.api(j, "client"); !errors.Is(e, identity.ErrForbidden) {
			t.Fatal("client chose setup details", e)
		}
	}
	if clientOperation("role.setup") || clientOperation("role.setup.open") {
		t.Fatal("peer access to local setup")
	}
	d := issue()
	if d.ReviewURL != "http://"+h.ep.Addr+"/#new-role="+d.Ticket || d.Ticket == "" || d.Status != "pending" {
		t.Fatal("missing setup link")
	}
	check := Job{Op: "approval.status", Ticket: d.Ticket}
	x, e := h.api(check, "client")
	must(t, e)
	pending := x.(RequestInfo)
	if !pending.Setup || pending.Status != "pending" || !v.isLocked() {
		t.Fatal("link changed vault state")
	}
	expired := issue()
	old := h.setupLinks[expired.Ticket]
	old.Expires = time.Now().Unix() - 1
	h.setupLinks[expired.Ticket] = old
	auth, e := h.unlock(pass)
	must(t, e)
	open := Job{Op: "role.setup.open", Ticket: d.Ticket}
	if _, e = h.api(open, "client"); e == nil {
		t.Fatal("caller opened owner form")
	}
	for _, id := range []string{expired.Ticket, "forged"} {
		if _, e = h.api(Job{Op: "role.setup.open", Ticket: id}, auth); !errors.Is(e, stale) {
			t.Fatal("invalid link", e)
		}
	}
	for range 2 {
		x, e = h.api(open, auth)
		must(t, e)
		view := x.(Inspection)
		if !view.EnableAccess || !view.Setup || view.ID != d.Ticket || view.Expires != pending.Expires || view.Mode != ask || view.DefaultGrants["key.use"] != allow {
			t.Fatal("wrong setup snapshot")
		}
	}
	j := Job{Op: "approval.approve", Name: "my-agent", Updated: x.(Inspection).Snapshot, Ticket: d.Ticket, ConfirmIncrease: true}
	if _, e = h.api(j, auth); !errors.Is(e, passwordRequired) {
		t.Fatal("password missing", e)
	}
	j.Password = pass
	j.RoleGrants = Grants{"key.delete": ask}
	if _, e = h.api(j, auth); e == nil || v.configured() {
		t.Fatal("invalid setup persisted")
	}
	j.RoleGrants = Grants{"key.use": ask}
	if _, e = h.api(j, "client"); e == nil {
		t.Fatal("client granted setup")
	}
	_, e = h.api(j, auth)
	must(t, e)
	if _, e = h.api(open, auth); !errors.Is(e, stale) {
		t.Fatal("link replay", e)
	}
	x, e = h.api(check, "client")
	must(t, e)
	r := x.(RequestInfo)
	if !r.Setup || r.ID != d.Ticket || r.Status != "approved" || r.CreatedRole != "my-agent" {
		t.Fatal("lost receipt")
	}
	check.Role = "my-agent"
	if _, e = h.api(check, "client"); !errors.Is(e, stale) {
		t.Fatal("other role read ticket", e)
	}
	if _, e = h.api(Job{Op: "role.request"}, "client"); !errors.Is(e, identity.ErrForbidden) {
		t.Fatal("implicit role.add", e)
	}
	another := issue()
	x, e = h.api(Job{Op: "role.setup.open", Ticket: another.Ticket}, auth)
	must(t, e)
	_, e = h.api(Job{Op: "approval.reject", Updated: x.(Inspection).Snapshot, Ticket: another.Ticket}, auth)
	must(t, e)
	x, e = h.api(Job{Op: "approval.status", Ticket: another.Ticket}, "client")
	must(t, e)
	if r := x.(RequestInfo); r.Status != "rejected" || r.CreatedRole != "" {
		t.Fatal("incorrect rejection")
	}
	blocked := issue()
	must(t, v.change(k[:32], func(s *State) error { (*s.Access.Default)[roleAdd] = deny; return nil }))
	if _, e = h.api(Job{Op: "role.setup"}, "client"); !errors.Is(e, identity.ErrForbidden) {
		t.Fatal("explicit deny", e)
	}
	if _, e = h.api(Job{Op: "role.setup.open", Ticket: blocked.Ticket}, auth); !errors.Is(e, identity.ErrForbidden) {
		t.Fatal("settings changed", e)
	}
	x, e = h.api(Job{Op: "approval.status", Ticket: blocked.Ticket}, "client")
	must(t, e)
	if x.(RequestInfo).Status != "rejected" {
		t.Fatal("unreported denial")
	}
}
