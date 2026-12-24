package keyper

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/native"
)

func secret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("interactive terminal required; use keyper ui for local entry")
	}
	fmt.Fprint(os.Stderr, prompt+": ")
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil || len(raw) == 0 {
		return "", errors.New("input cancelled or empty")
	}
	defer clear(raw)
	return string(raw), nil
}

func (v *Vault) input(prompt string, confirm bool) (string, error) {
	// A user-defined field name (even "Confirm") is data, not a label.
	if identity.ValidField(prompt) && !confirm {
		prompt = fmt.Sprintf(i18n.T("Credential value (%s)"), prompt)
	} else {
		prompt = i18n.T(prompt)
	}
	if v.dialog != nil {
		ctx, cancel := context.WithTimeout(context.Background(), native.PromptLimit)
		defer cancel()
		result, err := v.dialog(ctx, native.Request{Prompt: "keyper " + v.purpose + " · " + prompt, Confirm: confirm})
		defer clear(result.Values)
		if ctx.Err() != nil {
			return "", native.ErrCancelled
		}
		if err == nil {
			if result.Choice != "input" || len(result.Values) < 1 || result.Values[0] == "" {
				return "", native.ErrCancelled
			}
			if confirm && (len(result.Values) != 2 || result.Values[0] != result.Values[1]) {
				return "", errors.New("passwords do not match")
			}
			return result.Values[0], nil
		}
		if !errors.Is(err, native.ErrUnavailable) {
			return "", native.ErrCancelled
		}
	}
	if v.promptOnly {
		return "", errors.New("No secure window is available. The owner must run keyper init in a private terminal.")
	}
	p, err := secret(prompt)
	if err != nil || !confirm {
		return p, err
	}
	again, err := secret(i18n.T("Confirm password"))
	if err != nil {
		return "", err
	}
	if p != again {
		return "", errors.New("passwords do not match")
	}
	return p, nil
}
