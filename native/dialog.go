package native

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/fishstormX/fine-keyper/i18n"
)

//go:embed dialog.js
var macScript string

//go:embed pip.svg
var appIcon string

//go:embed dialog.ps1
var windowsScript string

const PromptLimit = 2 * time.Minute

var ErrUnavailable = errors.New("native input unavailable")
var ErrCancelled = errors.New("secure input cancelled")

type Request struct {
	ApprovalPassword bool          `json:"-"`
	Approve          string        `json:"-"`
	Icon             string        `json:"icon,omitempty"`
	Title            string        `json:"title,omitempty"`
	Summary          string        `json:"summary,omitempty"`
	Labels           i18n.Messages `json:"labels,omitempty"`
	Review           string        `json:"review,omitempty"`
	Prompt           string        `json:"prompt,omitempty"`
	Confirm          bool          `json:"confirm,omitempty"`
}

type Response struct {
	Choice string   `json:"choice"`
	Values []string `json:"values"`
}

type Dialog func(context.Context, Request) (Response, error)

func RemoteSession() bool {
	for _, k := range []string{"SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "SSH_ORIGINAL_COMMAND"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

// Only a private child pipe carries secure field results. Unexpected output,
// platform errors and script diagnostics must never reach stdout or logs.
func Show(ctx context.Context, request Request) (Response, error) {
	var reply Response
	if !desktopAvailable() || (request.Review != "" && request.Approve == "") {
		return reply, ErrUnavailable
	}
	if runtime.GOOS == "linux" {
		if request.ApprovalPassword || request.Confirm {
			prompts := []string{request.Prompt}
			if request.Confirm {
				prompts = append(prompts, i18n.T("Confirm password"))
			}
			for _, prompt := range prompts {
				raw, err := exec.CommandContext(ctx, "/usr/bin/zenity", "--password", "--title=Fine Keyper · "+prompt).Output()
				defer clear(raw)
				if err != nil {
					return Response{}, ErrCancelled
				}
				reply.Values = append(reply.Values, strings.TrimSuffix(string(raw), "\n"))
			}
			reply.Choice = "input"
			return reply, nil
		}
		if request.Review == "" {
			return reply, ErrUnavailable
		}
		return zenityReview(ctx, request)
	}
	if runtime.GOOS == "darwin" {
		request.Icon = appIcon
	}
	request.Labels = i18n.Messages{}
	for _, key := range []string{"Details", "Hide details", "Later", "Approve", "Reject", "OK", "Cancel", "Value", "Confirm", "New vault password", "Confirm password", "Hidden input", "Click to enter securely"} {
		request.Labels[key] = i18n.T(key)
	}
	if request.Review != "" {
		request.Labels["Approve"] = request.Approve
	}
	cmd := nativeCommand(ctx)
	if cmd == nil {
		return reply, ErrUnavailable
	}
	data, _ := json.Marshal(request)
	cmd.Stdin = bytes.NewReader(data)
	raw, err := cmd.Output()
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return Response{}, ErrUnavailable
	}
	return reply, nil
}

// Zenity has no inline disclosure control. Redisplay the same ticket with
// the requested detail level under the original deadline and prompt lock.
func zenityReview(ctx context.Context, request Request) (Response, error) {
	expanded := false
	for ctx.Err() == nil {
		body := request.Title + "\n\n" + request.Summary
		width, height, toggle := "510", "245", i18n.T("Details")
		if expanded {
			body += "\n\n" + request.Review
			width, height, toggle = "680", "560", i18n.T("Hide details")
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/zenity", "--text-info", "--title=Fine Keyper", "--width="+width, "--height="+height, "--ok-label="+i18n.T("Later"), "--cancel-label="+i18n.T("Cancel"), "--extra-button="+toggle, "--extra-button="+i18n.T("Reject"), "--extra-button="+request.Approve)
		cmd.Stdin = strings.NewReader(body)
		raw, err := cmd.Output()
		if err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1) {
			return Response{}, ErrUnavailable
		}
		switch strings.TrimSpace(string(raw)) {
		case toggle:
			expanded = !expanded
		case request.Approve:
			return Response{Choice: "approve"}, nil
		case i18n.T("Reject"):
			return Response{Choice: "reject"}, nil
		default:
			return Response{Choice: "later"}, nil
		}
	}
	return Response{Choice: "later"}, nil
}

func OpenPage(url string) bool {
	if RemoteSession() {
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
