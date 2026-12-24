package main

import (
	"errors"
	"testing"
	"time"
)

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
		if _, e := h.api(j, "client"); !errors.Is(e, forbidden) {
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
	if _, e = h.api(Job{Op: "role.request"}, "client"); !errors.Is(e, forbidden) {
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
	if _, e = h.api(Job{Op: "role.setup"}, "client"); !errors.Is(e, forbidden) {
		t.Fatal("explicit deny", e)
	}
	if _, e = h.api(Job{Op: "role.setup.open", Ticket: blocked.Ticket}, auth); !errors.Is(e, forbidden) {
		t.Fatal("settings changed", e)
	}
	x, e = h.api(Job{Op: "approval.status", Ticket: blocked.Ticket}, "client")
	must(t, e)
	if x.(RequestInfo).Status != "rejected" {
		t.Fatal("unreported denial")
	}
}
