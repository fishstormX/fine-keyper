package keyper

import (
	"context"
	"encoding/json"
	"errors"
	testflag "flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
	"github.com/fishstormX/fine-keyper/providers"
)

func fakeDialog(choice string) native.Dialog {
	return func(context.Context, native.Request) (native.Response, error) {
		return native.Response{Choice: choice}, nil
	}
}

func TestImmediateDecisions(t *testing.T) {
	v, k := setup(t)
	key := k[:32]
	for _, choice := range []string{"approve", "reject", "later", "closed", "unavailable"} {
		source := demoSource(choice, "https://example.invalid")
		v.dialog = func(ctx context.Context, q native.Request) (native.Response, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("missing deadline")
			}
			for _, want := range []string{"GET", "https://example.invalid/user", "managed", choice} {
				if !strings.Contains(q.Summary, want) {
					t.Fatalf("missing %s", want)
				}
			}
			if q.Title != i18n.T("Fine Keyper — Allow this call?") || q.Approve != i18n.T("Allow future calls") || !strings.Contains(q.Review, i18n.T("This action can send data or make changes.")) || strings.Contains(q.Summary, "SHA-256") || !strings.Contains(q.Review, "SHA-256") || !strings.Contains(q.Review, source) {
				t.Fatal("incorrect summary or details")
			}
			if q.Prompt != "" || strings.Contains(q.Summary+q.Review, fixture) {
				t.Fatal("unexpected secret or password prompt")
			}
			s, _, err := v.read(key)
			must(t, err)
			if len(s.Tickets) == 0 || s.Actions[choice].Approved != "" {
				t.Fatal("dialog shown before pending commit")
			}
			if choice == "unavailable" {
				return native.Response{}, native.ErrUnavailable
			}
			return native.Response{Choice: choice}, nil
		}
		result, err := v.use(Job{Op: "action.request", Source: source}, key)
		s, _, readErr := v.read(key)
		must(t, readErr)
		if choice == "reject" {
			if err == nil || !strings.Contains(err.Error(), "rejected") || s.Audit[0].Event != "approval.rejected" || s.Tickets[s.Audit[0].Request].Info.Status != "rejected" {
				t.Fatal("rejection not persisted")
			}
			continue
		}
		must(t, err)
		d := result.(Decision)
		ticket := s.Tickets[d.Ticket]
		if d.Ticket == "" || ticket.Info.Status != d.Status {
			t.Fatal("inconsistent status")
		}
		if choice == "approve" {
			if d.Status != "approved" || !s.approved(choice, s.Actions[choice]) || s.Audit[1].Event != "action.approved.manual" {
				t.Fatal("missing manual approval")
			}
		} else if d.Status != "pending" || d.Prompted != (choice != "unavailable") {
			t.Fatal("expected pending")
		}
	}
}

func TestImmediateSnapshotAndExclusion(t *testing.T) {
	v, k := setup(t)
	key := k[:32]
	for _, change := range []string{"source", "credential", "file"} {
		src := demoSource(change, "https://example.invalid")
		var calls int
		v.dialog = func(ctx context.Context, r native.Request) (native.Response, error) {
			calls++
			if calls > 1 {
				t.Fatal("same ticket prompted twice")
			}
			_, err := v.use(Job{Op: "action.request", Source: src}, key)
			must(t, err)
			_, err = v.recoverPrompts(func(j Job) (any, error) { return v.useAs(j, key, localActor(""), true) })
			must(t, err)
			switch change {
			case "source":
				_, err = v.admin(Job{Op: "action.save", Name: change, Source: src + " "}, k)
			case "credential":
				_, err = v.admin(Job{Op: "update", Item: Credential{Name: "managed", Mode: "managed"}, Values: map[string]string{"token": fixture}}, k)
			}
			must(t, err)
			return native.Response{Choice: "approve"}, nil
		}
		_, err := v.use(Job{Op: "action.request", Source: src, verify: func() bool { return change != "file" }}, key)
		if err == nil || calls != 1 {
			t.Fatalf("expected stale %s", change)
		}
		s, _, err := v.read(key)
		must(t, err)
		if s.Actions[change].Approved != "" {
			t.Fatal("approved stale request")
		}
		must(t, v.change(key, func(s *State) error { s.Tickets = nil; return nil }))
	}
}

func TestDialogBoundaries(t *testing.T) {
	v, key, agent, reviewer := configuredVault(t)
	v.dialog = func(context.Context, native.Request) (native.Response, error) {
		t.Fatal("unexpected prompt")
		return native.Response{}, nil
	}
	for _, src := range []string{
		"name: code\ntype: python\ncredential: managed\nurl: https://example.invalid/user\nscript: pass",
		"name: trusted\ntype: python\ncredential: managed\ninject: [token]\nscript: pass",
		strings.Replace(providers.Templates()["command"], "credential: command", "credential: managed", 1),
	} {
		x, err := v.useAs(Job{Op: "action.request", Source: src}, key, agent, false)
		must(t, err)
		if x.(Decision).Status != "pending" {
			t.Fatal("code not queued")
		}
	}
	_, err := v.useAs(Job{Op: "action.request", Source: demoSource("quiet", "https://example.invalid"), NoPopup: true}, key, agent, false)
	must(t, err)
	_, err = v.useAs(Job{Op: "action.request", Source: demoSource("allowed", "https://example.invalid")}, key, localActor("reader"), false)
	must(t, err)
	if _, err = v.useAs(Job{Op: "action.request", Source: demoSource("denied", "https://example.invalid")}, key, reviewer, false); err == nil {
		t.Fatal("denied proposal")
	}
	must(t, v.change(key, func(s *State) error {
		u := s.Access.Users["reviewer"]
		u.Permissions = Grants{"action.add": ask}
		s.Access.Users["reviewer"] = u
		return nil
	}))
	_, err = v.useAs(Job{Op: "action.request", Source: demoSource("reviewer", "https://example.invalid")}, key, reviewer, false)
	must(t, err)
}

func TestPromptRunConsumesOnce(t *testing.T) {
	v, key, a, _ := configuredVault(t)
	var hits, windows, passwords atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+fixture {
			t.Error("invalid credential")
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	old := action.HTTPClient.Transport
	action.HTTPClient.Transport = srv.Client().Transport
	defer func() { action.HTTPClient.Transport = old }()
	v.dialog = func(ctx context.Context, q native.Request) (native.Response, error) {
		if q.ApprovalPassword {
			passwords.Add(1)
			return native.Response{Choice: "input", Values: []string{pass}}, nil
		}
		windows.Add(1)
		if strings.Contains(q.Review, fixture) {
			t.Fatal("plaintext exposed")
		}
		return native.Response{Choice: "approve"}, nil
	}
	_, err := v.useAs(Job{Op: "action.request", Source: demoSource("one", srv.URL)}, key, a, false)
	must(t, err)
	j := Job{Op: "run", Name: "one"}
	_, err = v.useAs(j, key, a, false)
	must(t, err)
	s, _, err := v.read(key)
	must(t, err)
	for id, tk := range s.Tickets {
		if tk.Info.Op == "key.use" {
			j.Ticket = id
		}
	}
	if j.Ticket == "" || s.Tickets[j.Ticket].Info.Status != "consumed" {
		t.Fatal("run ticket not spent")
	}
	if _, err = v.useAs(j, key, a, false); err == nil {
		t.Fatal("replayed")
	}
	if hits.Load() != 1 || windows.Load() != 2 || passwords.Load() != 2 {
		t.Fatal("unexpected runs or prompts")
	}
}

func TestSecureInputPurpose(t *testing.T) {
	for _, tc := range []struct{ prompt, want string }{
		{"Vault password", i18n.T("Vault password")},
		{"token", strings.Replace(i18n.T("Credential value (%s)"), "%s", "token", 1)},
		{"Confirm", strings.Replace(i18n.T("Credential value (%s)"), "%s", "Confirm", 1)},
	} {
		v := Vault{purpose: "add test", dialog: func(_ context.Context, q native.Request) (native.Response, error) {
			if q.Prompt != "keyper add test · "+tc.want || q.Confirm || q.Review != "" {
				t.Error("unexpected secure input purpose")
			}
			return native.Response{Choice: "cancel"}, nil
		}}
		if _, err := v.input(tc.prompt, false); !errors.Is(err, native.ErrCancelled) {
			t.Fatal("unexpected cancellation result")
		}
	}
}

func TestSecureInputRouting(t *testing.T) {
	v := Vault{dialog: func(_ context.Context, q native.Request) (native.Response, error) {
		if !q.Confirm || q.Review != "" {
			t.Fatal("expected separate confirmation fields")
		}
		return native.Response{Choice: "input", Values: []string{pass, pass}}, nil
	}}
	if result, err := v.input("init", true); err != nil || result != pass {
		t.Fatal("input failed")
	}
	v.dialog = fakeDialog("cancel")
	if _, err := v.input("test", false); !errors.Is(err, native.ErrCancelled) {
		t.Fatal("cancel fell through")
	}
	v.dialog = fakeDialog("input")
	if _, err := v.input("test", false); !errors.Is(err, native.ErrCancelled) {
		t.Fatal("empty accepted")
	}
	for _, flags := range [][]string{nil, {"--json"}, {"--terminal"}, {"--terminal", "--json"}, {"--json", "--terminal"}} {
		o, args, err := options(append([]string{"init"}, flags...))
		must(t, err)
		if o.terminal != slices.Contains(flags, "--terminal") || !slices.Equal(args, []string{"init"}) {
			t.Fatalf("incorrect input routing for %v", flags)
		}
	}
	t.Setenv("SSH_CONNECTION", "session")
	if !native.RemoteSession() {
		t.Fatal("missed SSH")
	}
}

func TestSourceVerificationRPC(t *testing.T) {
	// Exercise the real output formatter and flag handling with a simulated
	// owner desktop in the parent process.
	if os.Getenv("KEYPER_TEST_JSON_CLI") == "1" {
		os.Args = append([]string{os.Args[0]}, testflag.Args()...)
		Main()
		os.Exit(0)
	}

	for _, transport := range []string{"http", "peer"} {
		t.Run(transport, func(t *testing.T) {
			v, k := setup(t)
			v.dialog = func(_ context.Context, q native.Request) (native.Response, error) {
				for _, choice := range []string{"later", "reject"} {
					if strings.Contains(q.Review, "\nname: "+choice+"\n") {
						return native.Response{Choice: choice}, nil
					}
				}
				return native.Response{Choice: "approve"}, nil
			}
			h := serviceHost{v: v, key: k[:32], ep: endpoint{Token: "local", SourceCheck: true}}
			c, err := openVault(v.dir)
			must(t, err)
			defer c.db.Close()
			if transport == "http" {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				must(t, err)
				h.ep.Addr = l.Addr().String()
				data, _ := json.Marshal(h.ep)
				must(t, os.WriteFile(v.endpoint(), data, 0600))
				srv := &http.Server{Handler: h.handler()}
				defer srv.Close()
				go srv.Serve(l)
			} else {
				c.remote = true
				c.socket = filepath.Join(v.dir, "s")
				if runtime.GOOS == "windows" {
					c.socket = "test-" + b64.EncodeToString(random(9))
				}
				if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
					dir, err := os.MkdirTemp("/tmp", "kp")
					must(t, err)
					defer os.RemoveAll(dir)
					c.socket = filepath.Join(dir, "rpc")
				}
				l, err := identity.Listen(c.socket)
				must(t, err)
				defer l.Close()
				go h.peers(l)
			}
			t.Setenv("KEYPER_HOME", v.dir)
			for _, name := range []string{"SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "SSH_ORIGINAL_COMMAND"} {
				t.Setenv(name, "")
			}
			file := filepath.Join(v.dir, "request.yaml")
			for _, tc := range []struct {
				name, status string
				flags        []string
			}{
				{"desktop", "approved", []string{"--json"}},
				{"terminal", "pending", []string{"--json", "--terminal"}},
				{"ssh", "pending", []string{"--json"}},
			} {
				if tc.name == "ssh" {
					t.Setenv("SSH_CONNECTION", "session")
				}
				must(t, os.WriteFile(file, []byte(demoSource(tc.name, "https://example.invalid")), 0600))
				args := []string{"-test.run=^TestSourceVerificationRPC$", "--", "action", "request", file}
				if c.remote {
					args = append(args, "--socket", c.socket)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				child := exec.CommandContext(ctx, os.Args[0], append(args, tc.flags...)...)
				child.Env = append(os.Environ(), "KEYPER_TEST_JSON_CLI=1")
				result, err := child.Output()
				cancel()
				must(t, err)
				var d Decision
				must(t, json.Unmarshal(result, &d))
				if d.Status != tc.status || d.Ticket == "" {
					t.Fatalf("%s: expected %s with ticket, got %s", tc.name, tc.status, d.Status)
				}
				if d.Next != "" || d.OwnerCommand != "" {
					t.Fatal("submission must not skip the explicit review step")
				}
				if d.Status == "pending" {
					flags := []string{"approve", d.Ticket}
					if c.remote {
						flags = append(flags, "--socket", c.socket)
					}
					x, err := cli(append(flags, tc.flags...))
					must(t, err)
					deferred := x.(Decision)
					if deferred.Status != "pending" || deferred.OwnerCommand != "keyper approvals approve "+d.Ticket+" --terminal" || deferred.Next != ownerConfirmation || deferred.Message == "" {
						t.Fatal("missing handoff for", tc.name)
					}
				}
			}
			c.dialog = fakeDialog("reject")
			for _, choice := range []string{"approve", "later", "reject", "changed"} {
				j := Job{Op: "action.request", Source: demoSource(choice, "https://example.invalid"), verify: func() bool { return choice != "changed" }}
				x, err := c.local(j)
				if choice == "changed" || choice == "reject" {
					if err == nil {
						t.Fatal("unexpected approval")
					}
					continue
				}
				must(t, err)
				d, err := decodeAs[Decision](x)
				must(t, err)
				if (choice == "approve") != (d.Status == "approved") {
					t.Fatalf("wrong decision %s", choice)
				}
			}
		})
	}
}

func TestDialogDeadline(t *testing.T) {
	v, k := setup(t)
	v.dialog = func(ctx context.Context, q native.Request) (native.Response, error) {
		<-ctx.Done()
		return native.Response{Choice: "approve"}, nil
	}
	start := time.Now()
	x, err := v.dispatchCLI(Job{Op: "action.request", Source: demoSource("timeout", "https://example.invalid")}, clientOptions{wait: time.Second})
	must(t, err)
	d := x.(Decision)
	if !d.Prompted || d.Status != "pending" || time.Since(start) > 3*time.Second {
		t.Fatal("timeout not preserved")
	}
	s, _, err := v.read(k[:32])
	must(t, err)
	if s.Tickets[d.Ticket].Info.Status != "pending" {
		t.Fatal("timeout consumed ticket")
	}
}

func TestDashboardRequiresTerminalForCode(t *testing.T) {
	v, k := setup(t)
	h := serviceHost{v: v, key: k[:32], browser: "signed-in"}
	for _, source := range []string{
		"name: trusted\ntype: python\ncredential: managed\ninject: [token]\nscript: pass",
		"name: code\ntype: python\ncredential: managed\nurl: https://example.invalid/user\nscript: pass",
		strings.Replace(providers.Templates()["command"], "credential: command", "credential: managed", 1),
	} {
		a, err := action.Parse(source)
		must(t, err)
		_, err = h.api(Job{Op: "action.save", Source: source}, h.browser)
		must(t, err)
		if _, err = h.api(Job{Op: "action.approve", Name: a.Name, Confirm: a.Name, AllowPlaintext: true}, h.browser); err == nil || !strings.Contains(err.Error(), "terminal") {
			t.Fatal("dashboard must refuse code grants")
		}
	}
}

func TestPromptLockSurvivesInterruption(t *testing.T) {
	const id = "0123456789abcdef01234567"
	if dir := os.Getenv("KEYPER_TEST_LOCK_DIR"); dir != "" {
		v := Vault{dir: dir}
		if v.claimDialog(id) == nil {
			os.Exit(1)
		}
		os.Exit(0) // Exit without cleanup, like an interrupted command.
	}
	v := Vault{dir: t.TempDir()}
	child := exec.Command(os.Args[0], "-test.run=^TestPromptLockSurvivesInterruption$")
	child.Env = append(os.Environ(), "KEYPER_TEST_LOCK_DIR="+v.dir)
	must(t, child.Run())
	release := v.claimDialog(id)
	if release == nil {
		t.Fatal("interrupted dialog blocked recovery")
	}
	defer release()
	if v.claimDialog(id) != nil {
		t.Fatal("duplicate dialog")
	}
}
