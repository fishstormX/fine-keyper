package keyper

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDashboardControl(t *testing.T) {
	stopped := false
	h := &serviceHost{
		ep:      endpoint{Addr: "127.0.0.1:3000", Token: "runner", Control: "control"},
		browser: "browser", stop: func() { stopped = true },
	}
	handler := h.handler()
	call := func(op, token, origin string) int {
		r := httptest.NewRequest(http.MethodPost, "http://"+h.ep.Addr+"/_ui/"+op, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, token := range []string{"", h.ep.Token, h.browser} {
		if call("stop", token, "") != 403 || stopped {
			t.Fatal("invalid shutdown authority")
		}
	}
	if call("stop", h.ep.Control, "http://"+h.ep.Addr) != 403 || stopped {
		t.Fatal("browser shutdown")
	}
	if call("status", h.ep.Control, "") != 204 || stopped {
		t.Fatal("status")
	}
	h.jobs.RLock()
	if call("stop", h.ep.Control, "") != 409 || stopped {
		t.Fatal("interrupted a run")
	}
	h.jobs.RUnlock()
	if call("stop", h.ep.Control, "") != 204 || !stopped || h.jobs.TryRLock() {
		t.Fatal("shutdown admission")
	}
}

func TestDashboardStaleSession(t *testing.T) {
	v := &Vault{dir: t.TempDir()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("contacted a stale HTTP server")
	}))
	defer srv.Close()
	// Stale PID deliberately points at this process.
	raw, err := json.Marshal(endpoint{Addr: strings.TrimPrefix(srv.URL, "http://"), Control: "expired", PID: os.Getpid()})
	must(t, err)
	must(t, os.WriteFile(v.endpoint(), raw, 0600))
	for _, op := range []string{"stop", "status", "start"} {
		if _, err := v.dashboard([]string{op}, clientOptions{}); !errors.Is(err, errUIControl) {
			t.Fatal("stale session", op, err)
		}
	}
}
