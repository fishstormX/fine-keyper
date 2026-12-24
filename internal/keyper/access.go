package keyper

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os/user"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fishstormX/fine-keyper/internal/identity"
)

const (
	allow         = "allow"
	ask           = "ask"
	askNoPassword = "ask_no_password"
	deny          = "deny"
)

func builtInGrants() Grants {
	return Grants{"key.use": allow, "action.add": askNoPassword}
}

func needsReview(mode string) bool { return mode == ask || mode == askNoPassword }

// Missing or invalid grants fail closed at either level.
func stricterMode(account, role string) string {
	for _, mode := range []string{account, role} {
		if mode != allow && !needsReview(mode) {
			return deny
		}
	}
	if account == ask || role == ask {
		return ask
	}
	if account == askNoPassword || role == askNoPassword {
		return askNoPassword
	}
	return allow
}

var operations = []string{"action.add", "action.delete", "action.disable", "key.add", "key.update", "key.delete", "key.enable", "key.disable", "key.use", roleAdd}

type Grants map[string]string
type Account struct {
	Permissions Grants   `yaml:"permissions" json:"permissions"`
	Roles       []string `yaml:"roles" json:"roles,omitempty"`
	RequireRole bool     `yaml:"require_role" json:"require_role,omitempty"`
	Reviewer    bool     `yaml:"reviewer" json:"reviewer,omitempty"`
}

type Access struct {
	Default *Grants            `yaml:"default,omitempty" json:"default,omitempty"`
	Users   map[string]Account `yaml:"users,omitempty" json:"users,omitempty"`
	Roles   map[string]Grants  `yaml:"roles" json:"roles,omitempty"`
	IDs     map[string]string  `yaml:"-" json:"ids"`
}

type Actor struct {
	ID   string `json:"id"`
	Role string `json:"role,omitempty"`
}

type Rights struct {
	Actor
	User        string `json:"user"`
	Configured  bool   `json:"configured"`
	Reviewer    bool   `json:"reviewer"`
	Permissions Grants `json:"permissions"`
}

func localActor(role string) Actor {
	u, err := user.Current()
	if err != nil {
		return Actor{Role: role}
	}
	return Actor{ID: u.Uid, Role: role}
}

func parseAccess(src string) (*Access, error) {
	var c Access
	d := yaml.NewDecoder(strings.NewReader(src))
	d.KnownFields(true)
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || (c.Default == nil && len(c.Users) == 0) {
		return nil, errors.New("invalid access YAML: specify default and optional roles")
	}
	return resolveAccess(c)
}

// The OS, never a submitted id map, determines which principal a name binds to.
func resolveAccess(c Access) (*Access, error) {
	if c.Default == nil && len(c.Users) == 0 {
		return nil, errors.New("add at least one system user")
	}
	check := func(g Grants) error {
		for op, mode := range g {
			if op == roleAdd && mode != deny && (c.Default == nil || mode != ask) {
				return errRoleMode
			}
			if !slices.Contains(operations, op) || mode != allow && !needsReview(mode) && mode != deny {
				return errors.New("unknown permission or mode; use deny, ask, ask_no_password or allow")
			}
		}
		return nil
	}
	for role, g := range c.Roles {
		if !identity.ValidName(role) {
			return nil, identity.ErrInvalidName
		}
		if err := check(g); err != nil {
			return nil, err
		}
	}
	c.IDs = map[string]string{}
	if c.Default != nil {
		if len(c.Users) > 0 {
			return nil, errors.New("cannot combine default with legacy users")
		}
		if err := check(*c.Default); err != nil {
			return nil, err
		}
		for role, grants := range c.Roles {
			if err := withinDefault(role, grants, *c.Default); err != nil {
				return nil, err
			}
		}
		// Explicit role selection never grants access across OS accounts.
		id := localActor("").ID
		if id == "" {
			return nil, identity.ErrForbidden
		}
		c.IDs[id] = "self"
		return &c, nil
	}
	for name, account := range c.Users {
		if err := check(account.Permissions); err != nil {
			return nil, err
		}
		if account.RequireRole && (len(account.Roles) == 0 || account.Reviewer) {
			return nil, errors.New("require_role needs assigned roles and a separate reviewer account")
		}
		for _, role := range account.Roles {
			if _, ok := c.Roles[role]; !ok {
				return nil, errors.New("undefined role")
			}
		}
		var u *user.User
		var err error
		if name == "self" {
			u, err = user.Current()
		} else {
			u, err = user.Lookup(name)
		}
		if err != nil || u.Uid == "" || name == "" {
			return nil, errors.New("cannot resolve local OS user")
		}
		if _, exists := c.IDs[u.Uid]; exists {
			return nil, errors.New("duplicate OS identity")
		}
		c.IDs[u.Uid] = name
	}
	return &c, nil
}

// Intersect selected grants with default, or the legacy account ceiling.
func (s *State) rights(a Actor) (Rights, error) {
	r := Rights{Actor: a, Configured: s.Access != nil, Permissions: Grants{"key.read": deny}}
	if a.ID == "" {
		return r, identity.ErrForbidden
	}
	for _, op := range operations {
		r.Permissions[op] = deny
	}
	if s.Access == nil {
		if a.Role != "" || a.ID != localActor("").ID {
			return r, identity.ErrForbidden
		}
		r.User = "self"
		maps.Copy(r.Permissions, builtInGrants())
		return r, nil
	}
	name, ok := s.Access.IDs[a.ID]
	if !ok {
		return r, identity.ErrForbidden
	}
	r.User = name
	if s.Access.Default != nil {
		grants := *s.Access.Default
		if a.Role != "" {
			var found bool
			grants, found = s.Access.Roles[a.Role]
			if !found {
				return r, identity.ErrForbidden
			}
		}
		for _, op := range operations {
			mode := stricterMode((*s.Access.Default)[op], grants[op])
			if op != roleAdd || mode == ask {
				r.Permissions[op] = mode
			}
		}
		return r, nil
	}
	u := s.Access.Users[name]
	if a.Role == "" && u.RequireRole {
		return r, errors.New("permission denied: assigned --role required")
	}
	if a.Role != "" && !slices.Contains(u.Roles, a.Role) {
		return r, identity.ErrForbidden
	}
	r.Reviewer = u.Reviewer && a.Role == ""
	for op, mode := range u.Permissions {
		if op == roleAdd {
			continue
		}
		if a.Role != "" {
			mode = stricterMode(mode, s.Access.Roles[a.Role][op])
		}
		r.Permissions[op] = mode
	}
	return r, nil
}

// Discover only the named roles selectable by the authenticated OS account.
// This neither selects the default role nor requires it to be usable.
func (s *State) namedRoles(a Actor) (map[string]Grants, error) {
	if a.ID == "" || a.Role != "" {
		return nil, identity.ErrForbidden
	}
	roles := map[string]Grants{}
	if s.Access == nil {
		if a.ID != localActor("").ID {
			return nil, identity.ErrForbidden
		}
		return roles, nil
	}
	if _, ok := s.Access.IDs[a.ID]; !ok {
		return nil, identity.ErrForbidden
	}
	for name := range s.Access.Roles {
		r, err := s.rights(Actor{ID: a.ID, Role: name})
		if err == nil {
			roles[name] = r.Permissions
		}
	}
	return roles, nil
}

func (s *State) replaceAccess(c *Access) {
	s.Access = c
	s.Tickets = nil
	for name, b := range s.Actions {
		if b.Rule != "" || b.Requested {
			b.Approved, b.Rule, b.Requested = "", "", false
			s.Actions[name] = b
		}
	}
	event := "access.apply"
	if c == nil {
		event = "access.reset"
	}
	s.record(event, localActor("").ID)
}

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
