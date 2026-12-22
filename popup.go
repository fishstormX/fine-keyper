package main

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
)

//go:embed native/dialog.js
var macScript string

//go:embed native/dialog.ps1
var windowsScript string

const promptLimit = 2 * time.Minute

var noWindow = errors.New("native input unavailable")
var cancelled = errors.New("secure input cancelled")

type dialogRequest struct {
	Review  string `json:"review,omitempty"`
	Prompt  string `json:"prompt,omitempty"`
	Confirm bool   `json:"confirm,omitempty"`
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
	if !desktopAvailable() {
		return reply, noWindow
	}
	if runtime.GOOS == "linux" {
		if request.Review == "" {
			return reply, noWindow
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/zenity", "--text-info", "--title=Fine Keyper · HTTPS request", "--width=680", "--height=600", "--ok-label=Later", "--cancel-label=Cancel", "--extra-button=Reject", "--extra-button=Approve")
		cmd.Stdin = strings.NewReader(request.Review)
		raw, err := cmd.Output()
		if err != nil && len(raw) == 0 && cmd.ProcessState == nil {
			return reply, noWindow
		}
		reply.Choice = "later"
		switch strings.TrimSpace(string(raw)) {
		case "Approve":
			reply.Choice = "approve"
		case "Reject":
			reply.Choice = "reject"
		}
		return reply, nil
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

func (v *Vault) input(prompt string, confirm bool) (string, error) {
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
	p, err := secret(prompt)
	if err != nil || !confirm {
		return p, err
	}
	again, err := secret("Confirm password")
	if err != nil {
		return "", err
	}
	if p != again {
		return "", errors.New("passwords do not match")
	}
	return p, nil
}
