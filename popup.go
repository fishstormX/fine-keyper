package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

//go:embed native/dialog.js
var macScript string

//go:embed docs/images/pip.svg
var appIcon string

//go:embed native/dialog.ps1
var windowsScript string

const promptLimit = 2 * time.Minute

var noWindow = errors.New("native input unavailable")
var cancelled = errors.New("secure input cancelled")

type dialogRequest struct {
	approvalPassword bool
	Approve          string   `json:"-"`
	Icon             string   `json:"icon,omitempty"`
	Title            string   `json:"title,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	Labels           messages `json:"labels,omitempty"`
	Review           string   `json:"review,omitempty"`
	Prompt           string   `json:"prompt,omitempty"`
	Confirm          bool     `json:"confirm,omitempty"`
}
type dialogResponse struct {
	Choice string   `json:"choice"`
	Values []string `json:"values"`
}
type dialogFunc func(context.Context, dialogRequest) (dialogResponse, error)

func remoteSession() bool {
	for _, k := range []string{"SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "SSH_ORIGINAL_COMMAND"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

// Only a private child pipe carries secure field results. Unexpected output,
// platform errors and script diagnostics must never reach stdout or logs.
func systemDialog(ctx context.Context, request dialogRequest) (dialogResponse, error) {
	var reply dialogResponse
	if !desktopAvailable() || (request.Review != "" && request.Approve == "") {
		return reply, noWindow
	}
	if runtime.GOOS == "linux" {
		if request.approvalPassword || request.Confirm {
			prompts := []string{request.Prompt}
			if request.Confirm {
				prompts = append(prompts, tr("Confirm password"))
			}
			for _, prompt := range prompts {
				raw, err := exec.CommandContext(ctx, "/usr/bin/zenity", "--password", "--title=Fine Keyper · "+prompt).Output()
				defer clear(raw)
				if err != nil {
					return dialogResponse{}, cancelled
				}
				reply.Values = append(reply.Values, strings.TrimSuffix(string(raw), "\n"))
			}
			reply.Choice = "input"
			return reply, nil
		}
		if request.Review == "" {
			return reply, noWindow
		}
		return zenityReview(ctx, request)
	}
	if runtime.GOOS == "darwin" {
		request.Icon = appIcon
	}
	request.Labels = messages{}
	for _, key := range []string{"Details", "Hide details", "Later", "Approve", "Reject", "OK", "Cancel", "Value", "Confirm", "New vault password", "Confirm password", "Hidden input", "Click to enter securely"} {
		request.Labels[key] = tr(key)
	}
	if request.Review != "" {
		request.Labels["Approve"] = request.Approve
	}
	cmd := nativeCommand(ctx)
	if cmd == nil {
		return reply, noWindow
	}
	data, _ := json.Marshal(request)
	cmd.Stdin = bytes.NewReader(data)
	raw, err := cmd.Output()
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return dialogResponse{}, noWindow
	}
	return reply, nil
}

// Zenity has no inline disclosure control. Redisplay the same ticket with
// the requested detail level under the original deadline and prompt lock.
func zenityReview(ctx context.Context, request dialogRequest) (dialogResponse, error) {
	expanded := false
	for ctx.Err() == nil {
		body := request.Title + "\n\n" + request.Summary
		width, height, toggle := "510", "245", tr("Details")
		if expanded {
			body += "\n\n" + request.Review
			width, height, toggle = "680", "560", tr("Hide details")
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/zenity", "--text-info", "--title=Fine Keyper", "--width="+width, "--height="+height, "--ok-label="+tr("Later"), "--cancel-label="+tr("Cancel"), "--extra-button="+toggle, "--extra-button="+tr("Reject"), "--extra-button="+request.Approve)
		cmd.Stdin = strings.NewReader(body)
		raw, err := cmd.Output()
		if err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1) {
			return dialogResponse{}, noWindow
		}
		switch strings.TrimSpace(string(raw)) {
		case toggle:
			expanded = !expanded
		case request.Approve:
			return dialogResponse{Choice: "approve"}, nil
		case tr("Reject"):
			return dialogResponse{Choice: "reject"}, nil
		default:
			return dialogResponse{Choice: "later"}, nil
		}
	}
	return dialogResponse{Choice: "later"}, nil
}

func (v *Vault) input(prompt string, confirm bool) (string, error) {
	// A user-defined field name (even "Confirm") is data, not a label.
	if fieldName.MatchString(prompt) && !confirm {
		prompt = fmt.Sprintf(tr("Credential value (%s)"), prompt)
	} else {
		prompt = tr(prompt)
	}
	if v.dialog != nil {
		ctx, cancel := context.WithTimeout(context.Background(), promptLimit)
		defer cancel()
		result, err := v.dialog(ctx, dialogRequest{Prompt: "keyper " + v.purpose + " · " + prompt, Confirm: confirm})
		defer clear(result.Values)
		if ctx.Err() != nil {
			return "", cancelled
		}
		if err == nil {
			if result.Choice != "input" || len(result.Values) < 1 || result.Values[0] == "" {
				return "", cancelled
			}
			if confirm && (len(result.Values) != 2 || result.Values[0] != result.Values[1]) {
				return "", errors.New("passwords do not match")
			}
			return result.Values[0], nil
		}
		if !errors.Is(err, noWindow) {
			return "", cancelled
		}
	}
	if v.promptOnly {
		return "", errors.New("No secure window is available. The owner must run keyper init in a private terminal.")
	}
	p, err := secret(prompt)
	if err != nil || !confirm {
		return p, err
	}
	again, err := secret(tr("Confirm password"))
	if err != nil {
		return "", err
	}
	if p != again {
		return "", errors.New("passwords do not match")
	}
	return p, nil
}
