package keyper

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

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

func equal(x, y string) bool      { return x != "" && subtle.ConstantTimeCompare([]byte(x), []byte(y)) == 1 }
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
		listener, err := identity.Listen(v.socket)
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
	fmt.Printf("Fine Keyper · http://%s\n%s\n", h.ep.Addr, i18n.T("Keep this terminal open. Ctrl+C stops the local service."))
	if password == "" {
		go v.openDashboard()
	}
	srv := http.Server{Handler: h.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90*time.Second + native.PromptLimit, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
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
		c := http.Client{Timeout: 85*time.Second + native.PromptLimit, Transport: &http.Transport{}, CheckRedirect: action.HTTPClient.CheckRedirect}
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

// A password login can unlock both compartments for the browser. A
// CLI service token or a keyring unlock never gets this session key.
func (h *serviceHost) browserKeys(password, auth string) ([]byte, error) {
	h.mu.Lock()
	if !h.browserValid(auth) || len(h.key) != 32 {
		h.mu.Unlock()
		return nil, locked
	}
	if !h.verify && len(h.manual) == 32 && password == "" {
		keys := append(bytes.Clone(h.key), h.manual...)
		h.mu.Unlock()
		return keys, nil
	}
	h.mu.Unlock()
	if password == "" {
		return nil, badPassword
	}
	return h.v.auth(password)
}

func (h *serviceHost) setVerification(j Job, auth string) (any, error) {
	if j.Verify == nil || j.Password == "" {
		return nil, badPassword
	}
	keys, err := h.v.auth(j.Password)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.browserValid(auth) || h.v.isLocked() {
		return nil, locked
	}
	err = h.v.change(keys[:32], func(s *State) error {
		s.UIVerify = *j.Verify
		event := "ui.verification.disabled"
		if s.UIVerify {
			event = "ui.verification.enabled"
		}
		s.record(event, "dashboard")
		return nil
	})
	if err != nil {
		return nil, err
	}
	h.verify = *j.Verify
	clear(h.manual)
	h.manual = nil
	if !h.verify {
		h.manual = bytes.Clone(keys[32:])
	}
	return map[string]bool{"uiVerify": h.verify}, nil
}

var terminalApproval = errors.New("code approval requires a terminal: keyper action approve NAME (add --allow-plaintext for inject)")

func (h *serviceHost) decideBrowser(j Job, key []byte, verify bool) (any, error) {
	var result RequestInfo
	err := h.v.change(key, func(s *State) error {
		t, ok := s.Tickets[j.Ticket]
		if !ok || j.Updated != t.Info.Snapshot {
			return stale
		}
		if j.Op == "approval.approve" && verify && !j.passwordVerified && s.reviewInfo(t.Info).Mode != askNoPassword {
			return badPassword
		}
		if j.Op == "approval.approve" && t.Info.Op == roleAdd && !j.ConfirmIncrease {
			return errors.New("Confirm the increased permissions before saving.")
		}
		if j.Op == "approval.approve" && (t.Info.Op == "action.add" || t.Info.Op == "key.use") {
			a, err := action.Parse(s.Actions[t.Info.Name].Source)
			if err != nil || a.Type != "http" || a.Plaintext() {
				return terminalApproval
			}
		}
		var err error
		j.browserInput = true
		result, err = s.decide(j, localActor("").ID, true, key)
		return err
	})
	return result, err
}

const browserLifetime = 24 * time.Hour

// Call with mu held. Expiry revokes the browser only, never the CLI service.
func (h *serviceHost) clearBrowser() {
	if h.browserTimer != nil {
		h.browserTimer.Stop()
		h.browserTimer = nil
	}
	clear(h.manual)
	h.manual = nil
	h.browser = ""
	h.browserUntil = time.Time{}
}

func (h *serviceHost) browserValid(auth string) bool {
	if !h.browserUntil.IsZero() && !time.Now().Before(h.browserUntil) {
		h.clearBrowser()
	}
	return equal(h.browser, auth)
}

// Cookies are shared between loopback ports. Keep half the random session
// capability in an HttpOnly cookie and require the origin-scoped half too.
func (h *serviceHost) cookieName() string {
	return "keyper_" + strings.TrimPrefix(h.ep.Addr, "127.0.0.1:")
}

func (h *serviceHost) sessionCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: h.cookieName(), Value: value, Path: "/api", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (h *serviceHost) requestAuth(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if suffix, ok := strings.CutPrefix(auth, "Keyper "); ok {
		cookie, err := r.Cookie(h.cookieName())
		if err != nil || len(cookie.Value) != 22 || suffix == "" {
			return ""
		}
		return cookie.Value + suffix
	}
	return strings.TrimPrefix(auth, "Bearer ")
}
