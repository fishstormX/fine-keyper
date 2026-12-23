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
		if a.Title == "" || b.Title == "" || a.Approve == b.Approve || a.Approve != m.text("Allow future calls") || b.Approve != m.text("Allow once") {
			t.Fatal("ambiguous authorization scope", code)
		}
		for _, s := range []string{"test-param", "test-id", "test-digest", source, "UID", "501", m.text("System account"), m.text("Model role")} {
			if strings.Contains(b.Summary, s) || !strings.Contains(b.Review, s) {
				t.Fatal("incorrect disclosure", code)
			}
		}
		for _, s := range []string{"GET", "https://example.invalid", "managed", "demo", ".codex", m.text("No description. Check the request details.")} {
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

func TestApprovalRequestPreview(t *testing.T) {
	m := loadMessages("zh")
	src := templates()["gitlab"]
	a, err := parse(src)
	must(t, err)
	view := Inspection{RequestInfo: RequestInfo{ID: "test", Op: "action.add", Name: a.Name, Actor: localActor("codex")}, Review: &Review{Type: "http", Source: src, Digest: "test"}}
	q := reviewDialog(view, m)
	if !strings.Contains(q.Summary, "请求：GET "+a.URL) || !strings.Contains(q.Summary, "描述："+m.text(a.Description)) || !strings.Contains(q.Summary, ".codex") || strings.Contains(q.Summary, "PRIVATE-TOKEN") {
		t.Fatal("missing path template, description or role, or header disclosed")
	}
	view.Op = "key.use"
	view.Inputs = map[string]string{"project": "test project"}
	q = reviewDialog(view, m)
	if !strings.Contains(q.Summary, "GET https://gitlab.com/api/v4/projects/test%20project/merge_requests") || strings.Contains(q.Summary, "state=") || !strings.Contains(q.Review, src) {
		t.Fatal("public input not escaped, query exposed or original source lost")
	}
	view.Inputs["project"] = "bad/path"
	if reviewDialog(view, m).Review != "" {
		t.Fatal("misleading invalid target preview")
	}
	view.Op = "action.add"
	view.Review.Source = strings.Replace(src, "type: http", "type: http\nmethod: POST", 1)
	if !strings.Contains(reviewDialog(view, m).Summary, "请求：POST "+a.URL) {
		t.Fatal("method must follow the saved action")
	}
	view.Review.Source = strings.Replace(src, a.Description, `hello\nworld\u202e`, 1)
	q = reviewDialog(view, m)
	if !strings.Contains(q.Summary, "描述：hello world") || strings.Count(q.Summary, "\n") != 3 || strings.Contains(q.Summary, "\u202e") {
		t.Fatal("description changed dialog structure")
	}
}
