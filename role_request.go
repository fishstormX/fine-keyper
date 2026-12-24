package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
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
		return forbidden
	}
	if !validName.MatchString(name) {
		return invalid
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

func (v *Vault) roleDecision(info RequestInfo) Decision {
	d := Decision{Ticket: info.ID, Status: info.Status, Digest: info.Snapshot, Next: "owner_role_review"}
	if v.reviewBase != "" {
		d.ReviewURL = v.reviewBase + "/#role-request=" + info.ID
	} else {
		d.Message = tr("Start keyper ui and open Pending approvals to review this role request.")
	}
	return d
}
