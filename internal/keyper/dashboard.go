package keyper

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
	"github.com/fishstormX/fine-keyper/web"
)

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
		return nil, identity.ErrForbidden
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
		return nil, identity.ErrForbidden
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
			a, err := action.Parse(j.Source)
			if err != nil {
				return nil, err
			}
			j.Name = a.Name
		}
		err := h.v.change(key, func(s *State) error {
			if j.Op == "action.approve" {
				a, err := action.Parse(s.Actions[j.Name].Source)
				if err != nil {
					return err
				}
				if a.Type != "http" || a.Plaintext() {
					return terminalApproval
				}
			}
			return s.action(j)
		})
		return map[string]bool{"ok": err == nil}, err
	}
	return nil, identity.ErrForbidden
}

func (h *serviceHost) handler() http.Handler {
	static := web.Handler()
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
			_ = rc.SetReadDeadline(time.Now().Add(native.PromptLimit + 10*time.Second))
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
