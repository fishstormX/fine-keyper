package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestLanguageSelection(t *testing.T) {
	for tag, want := range map[string]string{"zh-Hans-CN": "zh", "ja_JP.UTF-8": "ja", "ko-KR": "ko", "es-MX": "es", "fr_CA": "fr", "C.UTF-8": "en", "de": "en", "": "en"} {
		if language(tag) != want {
			t.Errorf("language(%q) != %q", tag, want)
		}
	}
	if language("de", "fr-CH", "en") != "fr" {
		t.Fatal("ignored preferred language order")
	}
}

func TestLocalizedApproval(t *testing.T) {
	source := demoSource("demo", "https://example.invalid")
	view := Inspection{RequestInfo: RequestInfo{ID: "test-id", Op: "action.add", Name: "demo", Actor: Actor{ID: "501", Role: "codex"}}, Review: &Review{Type: "http", Source: source, Digest: "test-digest"}, Inputs: map[string]string{"project": "test-param"}}
	base := loadMessages("zh")
	if len(base) < 100 {
		t.Fatal("missing translations")
	}
	for _, code := range []string{"en", "zh", "ja", "ko", "es", "fr"} {
		m := loadMessages(code)
		if code != "en" {
			if len(m) != len(base) {
				t.Fatal("inconsistent catalog", code)
			}
			for key := range base {
				if m[key] == "" || strings.Count(key, "%s") != strings.Count(m[key], "%s") {
					t.Fatalf("invalid translation %s %q", code, key)
				}
			}
		}
		view.Op = "action.add"
		a := reviewDialog(view, m)
		view.Op = "key.use"
		b := reviewDialog(view, m)
		if a.Title == b.Title || a.Title == "" || b.Title == "" {
			t.Fatal("ambiguous authorization scope", code)
		}
		for _, s := range []string{"test-param", "test-id", "test-digest", source, "UID", "501"} {
			if strings.Contains(b.Summary, s) || !strings.Contains(b.Review, s) {
				t.Fatal("incorrect disclosure", code)
			}
		}
		for _, s := range []string{"GET", "https://example.invalid", "managed", "demo", m.text("System account"), m.text("Model role"), "codex"} {
			if !strings.Contains(b.Summary, s) {
				t.Fatal("missing approval summary", code)
			}
		}
		seen := map[string]bool{}
		for _, key := range []string{"Approve", "Reject", "Later", "Details", "Hide details", "Cancel"} {
			word := m.text(key)
			if seen[word] || code != "en" && word == key {
				t.Fatalf("ambiguous button %s %s", code, key)
			}
			seen[word] = true
		}
	}
}

func TestLocalizedCLI(t *testing.T) {
	if os.Getenv("KEYPER_TEST_LANG_CLI") == "1" {
		os.Args = []string{"keyper", "list", "--json"}
		main()
		os.Exit(0)
	}
	for _, code := range []string{"en", "zh", "ja", "ko", "es", "fr"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLocalizedCLI$")
		cmd.Env = append(os.Environ(), "KEYPER_TEST_LANG_CLI=1", "KEYPER_LANG="+code, "KEYPER_HOME="+t.TempDir())
		raw, err := cmd.CombinedOutput()
		var msg struct{ Error string }
		if err == nil || json.Unmarshal(raw, &msg) != nil || msg.Error != loadMessages(code).text("run keyper init first") {
			t.Fatal("invalid JSON error", code)
		}
	}
}

func TestAccountPresentation(t *testing.T) {
	m := loadMessages("zh")
	user := localActor("")
	name := accountName(user.ID)
	source := demoSource("demo", "https://example.invalid")
	view := Inspection{RequestInfo: RequestInfo{ID: "test", Op: "action.add", Name: "demo", Actor: user}, Review: &Review{Type: "http", Source: source, Digest: "test"}}
	q := reviewDialog(view, m)
	if !strings.Contains(q.Summary, m.text("Default role")) || !strings.Contains(q.Summary, name) || !strings.Contains(q.Review, user.ID) {
		t.Fatal("account or default role missing")
	}
	view.Actor.ID = "S-1-unknown"
	q = reviewDialog(view, m)
	if !strings.Contains(q.Summary, m.text("Unknown account")) || strings.Contains(q.Summary, view.Actor.ID) || !strings.Contains(q.Review, "SID") || !strings.Contains(q.Review, view.Actor.ID) {
		t.Fatal("unresolved identity not explained")
	}
}
