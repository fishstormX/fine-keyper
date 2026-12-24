package keyper

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

const service = "fine-keyper"

var locked = errors.New("vault locked: run keyper unlock")
var badPassword = errors.New("incorrect password or damaged vault")
var b64 = base64.RawURLEncoding

type Vault struct {
	uiPort       int
	reviewBase   string
	noOpen       bool
	promptOnly   bool
	dialog       native.Dialog
	purpose      string
	role, socket string
	remote       bool

	dir           string
	db            *sql.DB
	id            string
	salt, wrapped []byte
	system        bool
}

type Credential struct {
	Name        string   `json:"name"`
	Mode        string   `json:"mode"`
	Group       string   `json:"group"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	Fields      []string `json:"fields"`
	Disabled    bool     `json:"disabled"`
	Updated     string   `json:"updated"`
}

func managedCredential(name string, fields []string) Credential {
	return Credential{Name: name, Mode: "managed", Group: "default", Fields: fields}
}

type entry struct {
	Credential
	Sealed []byte
}

type Binding struct {
	Source    string `json:"source"`
	Approved  string `json:"approved,omitempty"`
	Rule      string `json:"rule,omitempty"`
	Requested bool   `json:"requested,omitempty"`
}

type Record struct {
	Operation string `json:"operation,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Role      string `json:"role,omitempty"`
	Reviewer  string `json:"reviewer,omitempty"`
	Request   string `json:"request,omitempty"`
	At        string `json:"at"`
	Event     string `json:"event"`
	Rule      string `json:"rule,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Name      string `json:"name"`
}

type State struct {
	Templates    map[string]string `json:",omitempty"`
	UIVerify     bool
	Expired      []RequestInfo
	Access       *Access
	Tickets      map[string]Ticket
	InboxThrough int64
	Items        map[string]entry
	Groups       []string
	Actions      map[string]Binding
	Policies     map[string]Policy
	Audit        []Record
}

type Catalog struct {
	Accounts map[string]string        `json:"accounts,omitempty"`
	Details  map[string]actionDetails `json:"details,omitempty"`
	UIVerify bool                     `json:"uiVerify,omitempty"`
	Requests []RequestInfo            `json:"requests,omitempty"`
	Items    []Credential             `json:"credentials"`
	Groups   []string                 `json:"groups"`
	Actions  map[string]Binding       `json:"actions"`
	Policies map[string]Policy        `json:"policies"`
	Audit    []Record                 `json:"audit"`
	System   bool                     `json:"system"`
}

func (s *State) catalog(system bool) Catalog {
	c := Catalog{Items: []Credential{}, Groups: s.Groups, Actions: map[string]Binding{}, Policies: s.Policies, Audit: s.Audit, System: system}
	// An SDK upgrade can invalidate an approval. Expose the review button
	// again without modifying the stored action on a read.
	for name, b := range s.Actions {
		if !s.approved(name, b) {
			b.Approved, b.Rule = "", ""
		} else {
			b.Approved = b.digest()
		}
		c.Actions[name] = b
	}
	for _, v := range s.Items {
		c.Items = append(c.Items, v.Credential)
	}
	sort.Slice(c.Items, func(i, j int) bool { return c.Items[i].Name < c.Items[j].Name })
	return c
}

func (s *State) record(event, name string) {
	s.auditAction(event, name, "", "")
}

func (s *State) auditAction(event, name, rule, digest string) {
	s.Audit = append([]Record{{At: time.Now().UTC().Format(time.RFC3339Nano), Event: event, Name: name, Rule: rule, Digest: digest}}, s.Audit...)
	if len(s.Audit) > 500 {
		s.Audit = s.Audit[:500]
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("secure random unavailable")
	}
	return b
}

func aead(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic("invalid key")
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic("GCM unavailable")
	}
	return g
}

func seal(key, data []byte, label string) []byte {
	g := aead(key)
	n := random(g.NonceSize())
	return g.Seal(n, n, data, []byte(label))
}

func unseal(key, data []byte, label string) ([]byte, error) {
	if len(key) != 32 {
		return nil, locked
	}
	g := aead(key)
	n := g.NonceSize()
	if len(data) < n {
		return nil, badPassword
	}
	out, err := g.Open(nil, data[:n], data[n:], []byte(label))
	if err != nil {
		return nil, badPassword
	}
	return out, nil
}

// A password unlocks both compartments. Only the managed key goes into the OS store.
func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func openVault(dir string) (*Vault, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "vault.db")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	v := &Vault{db: db, dir: dir}
	_, err = db.Exec(`PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS inbox_keys (id TEXT PRIMARY KEY, public BLOB, wrapped BLOB);
 CREATE TABLE IF NOT EXISTS inbox (seq INTEGER PRIMARY KEY AUTOINCREMENT,message BLOB);
 CREATE TABLE IF NOT EXISTS vault (slot INTEGER PRIMARY KEY CHECK(slot=1),id TEXT,salt BLOB,wrapped BLOB,system INTEGER,locked INTEGER,data BLOB,rev INTEGER)`)
	if err == nil {
		err = db.QueryRow("SELECT id,salt,wrapped,system FROM vault").Scan(&v.id, &v.salt, &v.wrapped, &v.system)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return nil, err
	}
	return v, nil
}

func (v *Vault) init(password string, portable bool) error {
	if v.id != "" {
		return errors.New("already initialized")
	}
	if len(password) < 12 {
		return errors.New("use at least 12 password bytes")
	}
	id := b64.EncodeToString(random(18))
	salt := random(16)
	k := derive(password, salt)
	defer clear(k)
	keys := random(64)
	defer clear(keys)
	wrapped := seal(k, keys, "keys:"+id)
	system := false
	if !portable {
		if keyring.Set(service, id, b64.EncodeToString(keys[:32])) == nil {
			r, err := keyring.Get(service, id)
			system = err == nil && r == b64.EncodeToString(keys[:32])
			if !system {
				_ = keyring.Delete(service, id)
			}
		}
	}
	s := State{Items: map[string]entry{}, Actions: map[string]Binding{}, Groups: []string{"default"}, Audit: []Record{}}
	s.record("initialized", "vault")
	data, _ := json.Marshal(s)
	_, err := v.db.Exec("INSERT INTO vault VALUES(1,?,?,?,?,0,?,0)", id, salt, wrapped, system, seal(keys[:32], data, "state:"+id))
	if err != nil {
		if system {
			_ = keyring.Delete(service, id)
		}
		return err
	}
	v.id = id
	v.salt = salt
	v.wrapped = wrapped
	v.system = system
	return v.prepareInbox(keys[:32])
}

func (v *Vault) auth(password string) ([]byte, error) {
	if v.id == "" {
		return nil, errors.New("run keyper init first")
	}
	k := derive(password, v.salt)
	defer clear(k)
	raw, err := unseal(k, v.wrapped, "keys:"+v.id)
	if err != nil || len(raw) != 64 {
		return nil, badPassword
	}
	if err := v.prepareInbox(raw[:32]); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func (v *Vault) isLocked() bool {
	var flag bool
	return v.db.QueryRow("SELECT locked FROM vault").Scan(&flag) != nil || flag
}

func (v *Vault) auto() ([]byte, error) {
	if !v.system || v.isLocked() {
		return nil, locked
	}
	s, err := keyring.Get(service, v.id)
	if err != nil {
		return nil, locked
	}
	key, err := b64.DecodeString(s)
	if err != nil || len(key) != 32 {
		return nil, locked
	}
	if err := v.prepareInbox(key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// Pre-ACL binaries must fail closed instead of silently discarding
// permissions on their next state write.
const accessFormat = "keyper-access-v1:"

func (v *Vault) configured() bool {
	var prefix []byte
	return v.db.QueryRow("SELECT substr(data,1,?) FROM vault", len(accessFormat)).Scan(&prefix) != nil || string(prefix) == accessFormat
}

func (v *Vault) read(key []byte) (State, int, error) {
	var data []byte
	var rev int
	var s State
	if err := v.db.QueryRow("SELECT data,rev FROM vault").Scan(&data, &rev); err != nil {
		return s, 0, err
	}
	label := "state:" + v.id
	if bytes.HasPrefix(data, []byte(accessFormat)) {
		data = data[len(accessFormat):]
		label = accessFormat + label
	}
	raw, err := unseal(key, data, label)
	if err != nil {
		return s, 0, err
	}
	defer clear(raw)
	err = json.Unmarshal(raw, &s)
	if err == nil {
		s.expire(time.Now().Unix())
		s.Access.capRoles()
	}
	return s, rev, err
}

func (v *Vault) change(key []byte, fn func(*State) error) error {
	for i := 0; i < 5; i++ {
		s, r, err := v.read(key)
		if err != nil {
			return err
		}
		if err = fn(&s); err != nil {
			return err
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		prefix := ""
		if s.Access != nil {
			prefix = accessFormat
		}
		data := append([]byte(prefix), seal(key, raw, prefix+"state:"+v.id)...)
		result, err := v.db.Exec("UPDATE vault SET data=?,rev=rev+1 WHERE rev=?", data, r)
		clear(raw)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			return nil
		}
	}
	return errors.New("concurrent modification, retry")
}

func (s *State) group(name string) error {
	if !identity.ValidName(name) {
		return identity.ErrInvalidName
	}
	for _, g := range s.Groups {
		if g == name {
			return nil
		}
	}
	s.Groups = append(s.Groups, name)
	return nil
}

func (s *State) put(c Credential, fields map[string]string, keys []byte, replace bool) error {
	if !identity.ValidName(c.Name) {
		return identity.ErrInvalidName
	}
	prev, exists := s.Items[c.Name]
	if exists != replace {
		return errors.New("credential already exists or missing for update")
	}
	if exists && prev.Mode != c.Mode {
		return errors.New("mode is immutable; delete and re-enter")
	}
	if c.Mode != "manual" && c.Mode != "managed" {
		return errors.New("mode must be manual or managed")
	}
	if c.Group == "" {
		c.Group = "default"
	}
	if err := s.group(c.Group); err != nil {
		return err
	}
	if len(fields) == 0 {
		return errors.New("at least one field is required")
	}
	c.Fields = nil
	for k, v := range fields {
		if !identity.ValidField(k) || v == "" {
			return errors.New("invalid or empty field")
		}
		c.Fields = append(c.Fields, k)
	}
	sort.Strings(c.Fields)
	c.Updated = time.Now().UTC().Format(time.RFC3339Nano)
	key := keys[:32]
	if c.Mode == "manual" {
		key = keys[32:]
	}
	data, _ := json.Marshal(fields)
	defer clear(data)
	s.Items[c.Name] = entry{c, seal(key, data, c.Mode+":"+c.Name)}
	if exists {
		s.revoke(c.Name)
	}
	s.record("saved", c.Name)
	return nil
}

func (s *State) revoke(name string) {
	for k, p := range s.Policies {
		if p.Credential == name && !p.Disabled {
			p.Disabled = true
			s.Policies[k] = p
			s.record("policy.disable", k)
		}
	}
	for k, b := range s.Actions {
		a, err := action.Parse(b.Source)
		if err != nil || a.Credential == name {
			b.Approved, b.Rule = "", ""
			s.Actions[k] = b
		}
	}
}

func (s *State) fields(name, mode string, key []byte) (map[string]string, error) {
	e, ok := s.Items[name]
	if !ok || e.Disabled || e.Mode != mode {
		return nil, fmt.Errorf("expected enabled %s credential", mode)
	}
	raw, err := unseal(key, e.Sealed, mode+":"+name)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var m map[string]string
	err = json.Unmarshal(raw, &m)
	return m, err
}

func home() string {
	if p := os.Getenv("KEYPER_HOME"); p != "" {
		return p
	}
	h, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(h) == "" {
		panic("home directory unavailable")
	}
	return filepath.Join(h, ".fine-keyper")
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
