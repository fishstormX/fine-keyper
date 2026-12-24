package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Only these fields may leave the local session file in CLI output.
type uiStatus struct {
	Running bool   `json:"running"`
	URL     string `json:"url,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

func (s uiStatus) String() string {
	if !s.Running {
		return tr("Dashboard stopped")
	}
	return fmt.Sprintf("%s · %s · PID %d", tr("Dashboard running"), s.URL, s.PID)
}

func (v *Vault) serviceLock() string { return filepath.Join(v.dir, "service.lock") }

func (v *Vault) serviceIdle() bool {
	if release := lockPrompt(v.serviceLock()); release != nil {
		release()
		return true
	}
	return false
}

var errUIControl = errors.New("cannot verify dashboard; check the original terminal")
var errUIBusy = errors.New("dashboard busy; finish active requests and try again")

const dashboardPort = 17861

func (v *Vault) dashboard(args []string, opts clientOptions) (any, error) {
	usage := errors.New("use keyper ui [start] [--port N] [--no-open] [--socket PATH], status or stop")
	op := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			i++
			port, err := strconv.Atoi(arg(args, i))
			if err != nil || port < 1 || port > 65535 || v.uiPort != 0 {
				return nil, usage
			}
			v.uiPort = port
		case "--no-open":
			v.noOpen = true
		case "start", "stop", "status":
			if op != "" {
				return nil, usage
			}
			op = args[i]
		default:
			return nil, usage
		}
	}
	if opts.wait != 0 || (op == "status" || op == "stop") && (v.uiPort != 0 || v.socket != "" || v.noOpen) {
		return nil, usage
	}
	if v.uiPort == 0 && (op == "" || op == "start") {
		v.uiPort = dashboardPort
	}
	if op == "" {
		if _, ok := v.running(); !ok {
			return nil, v.serve("")
		}
		op = "start"
	}
	e, running := v.running()
	if !running {
		if op != "start" {
			if !v.serviceIdle() {
				return nil, errUIBusy
			}
			return uiStatus{}, nil
		}
		var err error
		e, err = v.startUI(opts)
		if err != nil {
			return nil, err
		}
	}
	if e.Control == "" {
		// Older binaries and foreground unlock sessions have no UI control.
		return nil, errors.New("existing service has no dashboard controls; use its terminal")
	}
	// A stale file and a reused port do not identify a running dashboard.
	if v.serviceIdle() {
		return nil, errUIControl
	}
	if op == "start" && (v.socket != e.Socket || e.Addr != v.dashboardAddr()) {
		return nil, errors.New("dashboard already running with different port or socket settings")
	}
	if op != "stop" {
		if err := controlUI(e, "status"); err != nil {
			return nil, err
		}
		if op == "start" {
			v.openDashboard()
		}
		return uiStatus{Running: true, URL: "http://" + e.Addr, PID: e.PID}, nil
	}
	if err := controlUI(e, "stop"); err != nil {
		return nil, err
	}
	// Wait for cleanup, including the peer socket, before allowing a restart.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if v.serviceIdle() {
			return uiStatus{}, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, errors.New("dashboard still stopping; check keyper ui status")
}

// Use a per-launch control capability, separate from login and runner tokens.
// Never signal the PID from disk. It may already belong to a different process.
func controlUI(e endpoint, op string) error {
	if !loopbackAddress(e.Addr) || e.Control == "" || (op != "status" && op != "stop") {
		return errUIControl
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+e.Addr+"/_ui/"+op, nil)
	if err != nil {
		return errUIControl
	}
	req.Header.Set("Authorization", "Bearer "+e.Control)
	c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: httpClient.CheckRedirect}
	res, err := c.Do(req)
	if err != nil {
		return errUIControl
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusConflict {
		return errUIBusy
	}
	if res.StatusCode != http.StatusNoContent {
		return errUIControl
	}
	return nil
}

func (h *serviceHost) uiControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Origin") != "" || h.stop == nil || h.ep.Control == "" ||
		!equal("Bearer "+h.ep.Control, r.Header.Get("Authorization")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/_ui/stop":
		// Do not cut off an in-flight approval or run. Once stopping, keep
		// admission closed until the process exits.
		if !h.jobs.TryLock() {
			http.Error(w, "busy", http.StatusConflict)
			return
		}
		h.stop()
	case "/_ui/status":
	default:
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (v *Vault) startUI(opts clientOptions) (endpoint, error) {
	// Detect a conflicting listener before detaching, so the caller gets
	// a useful error and no browser opens on an unrelated service.
	probe, err := net.Listen("tcp4", v.dashboardAddr())
	if err != nil {
		return endpoint{}, errors.New("dashboard port unavailable; choose another with --port")
	}
	probe.Close()
	bin, err := os.Executable()
	if err != nil {
		return endpoint{}, err
	}
	args := []string{"ui", "--port", strconv.Itoa(v.uiPort), "--no-open"}
	if v.socket != "" {
		args = append(args, "--socket", v.socket)
	}
	if opts.terminal {
		args = append(args, "--terminal")
	}
	// Nil stdio connects to the null device. No inherited terminal, pipes,
	// log files or password transport. The child performs normal UI startup.
	cmd := exec.Command(bin, args...)
	detachUI(cmd)
	if err := cmd.Start(); err != nil {
		return endpoint{}, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	timeout := time.NewTimer(60 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return endpoint{}, errors.New("dashboard failed to start; run keyper ui for details")
		case <-timeout.C:
			// Only terminate the child we just created, never a stored PID.
			_ = cmd.Process.Kill()
			<-done
			return endpoint{}, errors.New("dashboard startup timed out")
		case <-tick.C:
			if e, ok := v.running(); ok && e.PID == cmd.Process.Pid {
				return e, nil
			}
		}
	}
}

func (v *Vault) dashboardAddr() string {
	port := v.uiPort
	if port == 0 {
		port = dashboardPort
	}
	return "127.0.0.1:" + strconv.Itoa(port)
}

// Use an absolute system opener with a locally constructed URL. Only the
// launcher opens the browser, never the detached child or keyper unlock.
func (v *Vault) openDashboard() {
	if !v.noOpen {
		openLocalPage("http://" + v.dashboardAddr())
	}
}

func openLocalPage(url string) bool {
	if remoteSession() {
		return false
	}
	if runtime.GOOS == "linux" {
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return false
		}
	} else if !desktopAvailable() {
		return false
	}
	if cmd := openURLCommand(url); cmd != nil && cmd.Start() == nil {
		go cmd.Wait()
		return true
	}
	return false
}
