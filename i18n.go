package main

import (
	"embed"
	"encoding/json"
	"os"
	"strings"
	"sync"
)

// English source strings are stable lookup keys shared with the dashboard.
//
//go:embed i18n/*.json
var languages embed.FS

type messages map[string]string

func language(tags ...string) string {
	for _, tag := range tags {
		parts := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(tag)), func(r rune) bool { return strings.ContainsRune("-_.@", r) })
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "zh", "en", "ja", "ko", "es", "fr":
			return parts[0]
		case "c", "posix":
			return "en"
		}
	}
	return "en"
}

func loadMessages(code string) messages {
	if code == "en" {
		return nil
	}
	b, err := languages.ReadFile("i18n/" + code + ".json")
	if err != nil {
		return nil
	}
	var m messages
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

var locale = sync.OnceValue(func() messages {
	if code := os.Getenv("KEYPER_LANG"); code != "" {
		return loadMessages(language(code))
	}
	return loadMessages(language(systemLanguages()...))
})

func (m messages) text(key string) string {
	if s := m[key]; s != "" {
		return s
	}
	return key
}
func tr(key string) string { return locale().text(key) }

// Localize errors at presentation time. RPC clients still compare canonical
// errors, and none of the caller-provided values are translated as UI text.
func localError(message string) string {
	if m := tr(message); m != message {
		return m
	}
	for _, pattern := range []string{
		"approval rejected (ticket %s)",
		"source file changed during review; ticket %s remains pending",
		"action %s already exists; choose another name",
		"expected enabled %s credential",
		"upstream HTTP %s",
		"Keyper already running at http://%s; sign in there or stop it first",
		"permission denied: %s",
		"nothing imported: %s",
	} {
		left, right, _ := strings.Cut(pattern, "%s")
		if value, ok := strings.CutPrefix(message, left); ok {
			if value, ok = strings.CutSuffix(value, right); ok {
				if left == "nothing imported: " {
					value = localError(value)
				}
				return strings.Replace(tr(pattern), "%s", value, 1)
			}
		}
	}
	return message
}
