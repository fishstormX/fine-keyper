package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/dist/* providers/*.yaml
var files embed.FS

type Job struct {
	ConfirmIncrease bool    `json:"confirmIncrease,omitempty"`
	RoleGrants      Grants  `json:"roleGrants,omitempty"`
	Verify          *bool   `json:"verify,omitempty"`
	Access          *Access `json:"access,omitempty"`
	Script          *string `json:"script,omitempty"`
	NoPopup         bool    `json:"noPopup,omitempty"`
	PromptSeconds   int     `json:"promptSeconds,omitempty"`
	CheckSource     bool    `json:"checkSource,omitempty"`
	verify          func() bool
	// Set in-process only, after authenticating the owner for this decision.
	passwordVerified bool
	browserInput     bool

	Role   string `json:"role,omitempty"`
	Ticket string `json:"ticket,omitempty"`

	Policy         Policy            `json:"-"`
	Previous       Binding           `json:"-"`
	Updated        string            `json:"updated,omitempty"`
	Confirm        string            `json:"confirm,omitempty"`
	Op             string            `json:"op"`
	Name           string            `json:"name"`
	Item           Credential        `json:"item"`
	Values         map[string]string `json:"values"`
	Source         string            `json:"source"`
	Digest         string            `json:"digest"`
	Password       string            `json:"password,omitempty"`
	AllowPlaintext bool              `json:"allowPlaintext,omitempty"`
}

func (v *Vault) admin(j Job, keys []byte) (any, error) {
	var result any = map[string]bool{"ok": true}
	err := v.change(keys[:32], func(s *State) error {
		switch j.Op {
		case "add", "update":
			return s.put(j.Item, j.Values, keys, j.Op == "update")
		case "get":
			m, err := s.fields(j.Name, "manual", keys[32:])
			if err != nil {
				return err
			}
			result = m
		case "group":
			if err := s.group(j.Name); err != nil {
				return err
			}
		case "delete", "enable", "disable":
			return s.changeCredential(j.Op, j.Name)
		case "action.save", "action.approve", "action.import", "action.disable", "action.delete":
			return s.action(j)
		case "policy.add", "policy.disable":
			return s.policy(j)
		default:
			return errors.New("unsupported operation")
		}
		s.record(j.Op, j.Name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
func (v *Vault) use(j Job, key []byte) (any, error) {
	return v.useAs(j, key, localActor(j.Role), false)
}

func clientOperation(op string) bool {
	switch op {
	case "ready", "list", "roles", "role.request", "credential.setup", "permissions", "approval.prompt", "run", "action.request", "action.disable", "action.delete", "key.add", "key.update", "key.delete", "key.disable", "key.enable", "approval.revision", "approval.list", "approval.show", "approval.approve", "approval.reject", "approval.status":
		return true
	}
	return false
}

func (v *Vault) useAs(j Job, key []byte, a Actor, owner bool) (any, error) {
	if v.isLocked() || len(key) != 32 {
		return nil, locked
	}
	if j.Op == "ready" {
		return true, nil
	}
	if j.Op == "roles" {
		s, _, err := v.read(key)
		if err != nil {
			return nil, err
		}
		return s.namedRoles(a)
	}
	if j.Op == "approval.prompt" {
		// A request to reopen a ticket conveys no reviewer authority.
		// Ignore client-supplied decisions, payloads and confirmation fields.
		s, _, err := v.read(key)
		if err != nil {
			return nil, err
		}
		if _, err = s.rights(a); err != nil {
			return nil, err
		}
		t, ok := s.Tickets[j.Ticket]
		if !ok || t.Info.Actor != a || t.Info.Status != "pending" || t.Info.Expires <= time.Now().Unix() {
			return nil, stale
		}
		if t.Info.OwnerInput {
			return v.credentialDecision(t.Info), nil
		}
		if t.Info.Op == roleAdd {
			return v.roleDecision(t.Info), nil
		}
		d := Decision{Status: "pending", Ticket: t.Info.ID, Name: t.Info.Name, Digest: t.Info.Snapshot}
		return v.promptSubmitted(Job{Op: "approval.prompt", NoPopup: j.NoPopup}, key, a, d)
	}
	if err := v.drain(key); err != nil {
		return nil, err
	}
	switch j.Op {
	case "permissions", "list", "review", "approval.revision", "approval.list", "approval.show", "approval.status":
		s, rev, err := v.read(key)
		if err != nil {
			return nil, err
		}
		r, err := s.rights(a)
		if err != nil && !owner {
			return nil, err
		}
		switch j.Op {
		case "approval.revision":
			if !r.Reviewer && !owner {
				return nil, forbidden
			}
			return rev, nil
		case "permissions":
			return r, nil
		case "list":
			c := s.catalog(v.system)
			if owner {
				c.UIVerify = s.UIVerify
				c.Details = make(map[string]actionDetails, len(c.Actions))
				for name, b := range c.Actions {
					c.Details[name] = describeAction(b.Source)
				}
				c.Requests = append(s.activeRequests(time.Now().Unix()), s.Expired...)
				c.Accounts = map[string]string{}
				for _, request := range c.Requests {
					id := request.Actor.ID
					if _, ok := c.Accounts[id]; !ok {
						c.Accounts[id] = accountName(id)
					}
				}
			}
			if r.Configured && !owner && !r.Reviewer {
				c.Policies = nil
				c.Audit = nil
			}
			return c, nil
		case "review":
			if !owner {
				return nil, forbidden
			}
			b, ok := s.Actions[j.Name]
			if !ok {
				return nil, errAction
			}
			review, err := s.review(j.Name, b.Source)
			if review.Source == "" {
				return nil, err
			}
			return review, nil
		default:
			return s.approvalRead(j, a, owner || r.Reviewer)
		}
	}
	if !clientOperation(j.Op) {
		return nil, forbidden
	}
	return v.perform(j, key, a, owner)
}

type endpoint struct {
	Addr, Token     string
	Control, Socket string
	PID             int
	SourceCheck     bool
}
type serviceHost struct {
	setupLinks   map[string]RequestInfo
	v            *Vault
	ep           endpoint
	mu           sync.Mutex
	key          []byte
	browser      string
	browserUntil time.Time
	browserTimer *time.Timer
	session      sync.RWMutex
	manual       []byte
	verify       bool
	jobs         sync.RWMutex
	stop         context.CancelFunc
}

func (h *serviceHost) active() []byte { h.mu.Lock(); defer h.mu.Unlock(); return bytes.Clone(h.key) }
func (h *serviceHost) unlock(password string) (string, error) {
	return h.establish(password, true)
}
func (h *serviceHost) establish(password string, browser bool) (string, error) {
	keys, err := h.v.auth(password)
	if err != nil {
		return "", err
	}
	defer clear(keys)
	if err = h.v.drain(keys[:32]); err != nil {
		return "", err
	}
	h.session.Lock()
	defer h.session.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	s, _, err := h.v.read(keys[:32])
	if err != nil {
		return "", err
	}
	if _, err = h.v.db.Exec("UPDATE vault SET locked=0"); err != nil {
		return "", err
	}
	clear(h.key)
	h.key = bytes.Clone(keys[:32])
	h.clearBrowser()
	h.verify = s.UIVerify
	if browser {
		h.browser = b64.EncodeToString(random(32))
		h.browserUntil = time.Now().Add(browserLifetime)
		until := h.browserUntil
		h.browserTimer = time.AfterFunc(browserLifetime, func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.browserUntil == until {
				h.clearBrowser()
			}
		})
		if !h.verify {
			h.manual = bytes.Clone(keys[32:])
		}
	}
	return h.browser, nil
}
func (h *serviceHost) lock() error {
	// Lock immediately even if an earlier request is waiting on an upstream.
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.key)
	h.key = nil
	h.clearBrowser()
	_, err := h.v.db.Exec("UPDATE vault SET locked=1")
	return err
}
func equal(x, y string) bool { return x != "" && subtle.ConstantTimeCompare([]byte(x), []byte(y)) == 1 }
func (h *serviceHost) api(j Job, auth string) (any, error) {
	if j.Op == "login" {
		token, err := h.unlock(j.Password)
		if err != nil {
			time.Sleep(400 * time.Millisecond)
			return nil, err
		}
		return map[string]string{"token": token}, nil
	}
	h.mu.Lock()
	ui := h.browserValid(auth)
	h.mu.Unlock()
	if !ui && !equal(h.ep.Token, auth) {
		return nil, errors.New("authentication required")
	}
	if j.Op == "lock" {
		return nil, h.lock()
	}
	if !ui && j.Op == "role.setup" {
		return h.setupLink(j)
	}
	if !ui && j.Role == "" && strings.TrimPrefix(j.Op, "scoped.") == "approval.status" {
		h.mu.Lock()
		link, exists := h.setupLinks[j.Ticket]
		h.mu.Unlock()
		if exists {
			if link.Expires <= time.Now().Unix() {
				link.Status = "expired"
			}
			return link, nil
		}
	}
	key := h.active()
	defer clear(key)
	if len(key) != 32 || h.v.isLocked() {
		return nil, locked
	}
	if !ui {
		j.Op = strings.TrimPrefix(j.Op, "scoped.")
		if clientOperation(j.Op) {
			return h.v.use(j, key)
		}
		return nil, errors.New("management requires local sign-in")
	}
	if j.Role != "" {
		return nil, forbidden
	}
	if j.Op == "ui.verification" {
		h.session.Lock()
		defer h.session.Unlock()
		return h.setVerification(j, auth)
	}
	h.session.RLock()
	defer h.session.RUnlock()
	h.mu.Lock()
	valid, verify := h.browserValid(auth), h.verify
	h.mu.Unlock()
	if !valid {
		return nil, locked
	}
	switch j.Op {
	case "role.setup.open":
		return h.openSetup(j.Ticket, key, auth)
	case "approval.show":
		s, _, err := h.v.read(key)
		if err != nil {
			return nil, err
		}
		return s.approvalRead(j, localActor(""), true)
	case "action.parts":
		return splitAction(j.Source), nil
	case "templates":
		s, _, err := h.v.read(key)
		if err != nil {
			return nil, err
		}
		return s.templateCatalog(), nil
	case "list", "review", "ready":
		return h.v.useAs(j, key, localActor(""), true)
	case "access.show", "access.preview", "access.apply", "access.reset":
		return h.accessSettings(j, key, auth)
	case "add", "update", "group", "delete", "enable", "disable", "get", "action.disable", "action.delete":
		keys, err := h.browserKeys(j.Password, auth)
		if err != nil {
			return nil, err
		}
		defer clear(keys)
		return h.v.admin(j, keys)
	case "approval.approve":
		if j.Password != "" {
			keys, err := h.v.auth(j.Password)
			if err != nil {
				return nil, err
			}
			clear(keys)
			j.passwordVerified = true
		}
	case "run", "action.request", "approval.reject", "action.approve", "action.save", "template.save", "template.delete":
		if verify || (j.Op == "action.approve" && j.Password != "") {
			keys, err := h.browserKeys(j.Password, auth)
			if err != nil {
				return nil, err
			}
			clear(keys)
			j.passwordVerified = true
		}
	default:
		return nil, forbidden
	}
	j.Password = ""
	if j.Op == "approval.approve" || j.Op == "approval.reject" {
		return h.decideBrowser(j, key, verify)
	}
	if j.Op == "action.request" || j.Op == "run" {
		return h.v.useAs(j, key, localActor(""), true)
	}
	if j.Op == "template.save" || j.Op == "template.delete" {
		err := h.v.change(key, func(s *State) error { return s.editTemplate(j) })
		return map[string]bool{"ok": err == nil}, err
	}
	// Never grant this capability to the on-disk CLI session token.
	if j.Op == "action.save" || j.Op == "action.approve" {
		if j.Op == "action.save" && j.Script != nil {
			draft, err := composeAction(j.Source, j.Script)
			if err != nil {
				return nil, err
			}
			j.Source = draft.Source
		}
		if j.Op == "action.save" && j.Name == "" {
			a, err := parse(j.Source)
			if err != nil {
				return nil, err
			}
			j.Name = a.Name
		}
		err := h.v.change(key, func(s *State) error {
			if j.Op == "action.approve" {
				a, err := parse(s.Actions[j.Name].Source)
				if err != nil {
					return err
				}
				if a.Type != "http" || a.plaintext() {
					return terminalApproval
				}
			}
			return s.action(j)
		})
		return map[string]bool{"ok": err == nil}, err
	}
	return nil, forbidden
}
func templates() map[string]string {
	out := map[string]string{}
	entries, _ := files.ReadDir("providers")
	for _, e := range entries {
		b, _ := files.ReadFile("providers/" + e.Name())
		source := string(b)
		if runtime.GOOS == "windows" && e.Name() == "command.yaml" {
			source = strings.Replace(source, "/absolute/path/to/trusted-program", `C:\path\to\trusted-program.exe`, 1)
		}
		out[strings.TrimSuffix(e.Name(), ".yaml")] = source
	}
	return out
}
func (h *serviceHost) handler() http.Handler {
	web, _ := fs.Sub(files, "web/dist")
	static := http.FileServer(http.FS(web))
	gate := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; style-src 'self' 'unsafe-inline'")
		if r.Host != h.ep.Addr || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+h.ep.Addr {
			http.Error(w, "forbidden", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_ui/") {
			h.uiControl(w, r)
			return
		}
		if r.URL.Path != "/api" {
			static.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "invalid request", 400)
			return
		}
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		default:
			http.Error(w, "busy", 429)
			return
		}
		if !h.jobs.TryRLock() {
			http.Error(w, "stopping", http.StatusServiceUnavailable)
			return
		}
		defer h.jobs.RUnlock()
		var j Job
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		if dec.Decode(&j) != nil {
			http.Error(w, "invalid JSON", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		auth := h.requestAuth(r)
		if j.CheckSource && r.Header.Get("Keyper-Source-Check") == "1" && equal(h.ep.Token, auth) {
			rc := http.NewResponseController(w)
			if rc.EnableFullDuplex() != nil {
				http.Error(w, "cannot verify source", 400)
				return
			}
			_ = rc.SetReadDeadline(time.Now().Add(promptLimit + 10*time.Second))
			j.verify = sourceVerifier(dec, w, rc.Flush)
			data, err := h.api(j, auth)
			writeReply(w, data, err)
			return
		}
		data, err := h.api(j, auth)
		if err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if j.Op == "login" {
			login := data.(map[string]string)
			token := login["token"]
			h.sessionCookie(w, token[:22], int(browserLifetime/time.Second))
			login["token"] = token[22:]
		} else if j.Op == "lock" && strings.HasPrefix(r.Header.Get("Authorization"), "Keyper ") {
			h.sessionCookie(w, "", -1)
		}
		json.NewEncoder(w).Encode(data)
	})
}
func (v *Vault) endpoint() string { return filepath.Join(v.dir, "session.json") }
func (v *Vault) running() (endpoint, bool) {
	var e endpoint
	b, err := os.ReadFile(v.endpoint())
	if err != nil || json.Unmarshal(b, &e) != nil || !loopbackAddress(e.Addr) {
		return e, false
	}
	c, err := net.DialTimeout("tcp", e.Addr, 300*time.Millisecond)
	if err != nil {
		return e, false
	}
	c.Close()
	return e, true
}
func loopbackAddress(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	n, numErr := strconv.ParseUint(port, 10, 16)
	return err == nil && host == "127.0.0.1" && numErr == nil && n > 0
}
func (v *Vault) serve(password string) error {
	if e, ok := v.running(); ok {
		return fmt.Errorf("Keyper already running at http://%s; sign in there or stop it first", e.Addr)
	}
	release := lockPrompt(v.serviceLock())
	if release == nil {
		return errUIBusy
	}
	defer release()
	addr := "127.0.0.1:0"
	if password == "" {
		addr = v.dashboardAddr()
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	defer l.Close()
	h := &serviceHost{v: v, ep: endpoint{Addr: l.Addr().String(), Token: b64.EncodeToString(random(32)), PID: os.Getpid(), SourceCheck: true}}
	v.reviewBase = "http://" + h.ep.Addr
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if password != "" {
		if _, err = h.establish(password, false); err != nil {
			return err
		}
	} else {
		h.ep.Control = b64.EncodeToString(random(32))
		h.ep.Socket = v.socket
		h.stop = stop
		h.key, _ = v.auto()
	}
	if v.socket != "" {
		listener, err := listenPeer(v.socket)
		if err != nil {
			return err
		}
		defer listener.Close()
		go h.peers(listener)
	}
	defer os.Remove(v.endpoint())
	b, _ := json.Marshal(h.ep)
	if err = os.WriteFile(v.endpoint(), b, 0600); err != nil {
		return err
	}
	fmt.Printf("Fine Keyper · http://%s\n%s\n", h.ep.Addr, tr("Keep this terminal open. Ctrl+C stops the local service."))
	if password == "" {
		go v.openDashboard()
	}
	srv := http.Server{Handler: h.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90*time.Second + promptLimit, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		limit, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if srv.Shutdown(limit) != nil {
			_ = srv.Close()
		}
	}()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}
func (v *Vault) local(j Job) (any, error) {
	j.Role = v.role
	j.NoPopup = v.dialog == nil
	j.CheckSource = !j.NoPopup && j.verify != nil
	if v.remote {
		return socketCall(v.socket, j)
	}
	data, err := v.dispatch(j)
	if j.Op == "action.request" && j.Role == "" && errors.Is(err, locked) && !v.configured() {
		return v.enqueue(j.Source)
	}
	return data, err
}
func (v *Vault) dispatch(j Job) (any, error) {
	if e, ok := v.running(); ok && j.Op != "review" {
		// CLI RPC never transports a password or accepts administrative writes.
		if j.Password != "" || !clientOperation(j.Op) && j.Op != "lock" && j.Op != "role.setup" {
			return nil, locked
		}
		if j.Role != "" || j.Ticket != "" {
			j.Op = "scoped." + j.Op
		}
		// Older services read a complete request before replying. Do not
		// open a duplex stream until the service advertises support.
		j.CheckSource = j.CheckSource && e.SourceCheck
		b, _ := json.Marshal(j)
		var body io.Reader = bytes.NewReader(b)
		var check *io.PipeWriter
		if j.CheckSource {
			r, w := io.Pipe()
			defer w.Close()
			check = w
			body = io.MultiReader(body, r)
		}
		req, _ := http.NewRequest("POST", "http://"+e.Addr+"/api", body)
		if check != nil {
			req.Header.Set("Keyper-Source-Check", "1")
		}
		req.Header.Set("Authorization", "Bearer "+e.Token)
		req.Header.Set("Content-Type", "application/json")
		c := http.Client{Timeout: 85*time.Second + promptLimit, Transport: &http.Transport{}, CheckRedirect: httpClient.CheckRedirect}
		res, err := c.Do(req)
		if err != nil {
			return nil, errors.New("local service unavailable")
		}
		defer res.Body.Close()
		if check != nil && res.StatusCode == http.StatusOK {
			return readReply(res.Body, check, j.verify)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		if res.StatusCode != 200 {
			var fail struct{ Error string }
			json.Unmarshal(raw, &fail)
			if fail.Error == "" || fail.Error == locked.Error() {
				return nil, locked
			}
			return nil, errors.New(fail.Error)
		}
		var data any
		err = json.Unmarshal(raw, &data)
		return data, err
	}
	if j.Op == "lock" {
		_, err := v.db.Exec("UPDATE vault SET locked=1")
		return nil, err
	}
	k, err := v.auto()
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return v.use(j, k)
}
