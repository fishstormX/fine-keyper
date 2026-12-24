package main

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"time"
)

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
			a, err := parse(s.Actions[t.Info.Name].Source)
			if err != nil || a.Type != "http" || a.plaintext() {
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
