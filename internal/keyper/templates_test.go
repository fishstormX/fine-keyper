package keyper

import (
	"strings"
	"testing"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/providers"
)

func TestDashboardTemplates(t *testing.T) {
	v, key := setup(t)
	h := serviceHost{v: v, ep: endpoint{Token: "cli"}}
	token, err := h.unlock(pass)
	must(t, err)
	catalog := func() map[string]templateView {
		t.Helper()
		x, err := h.api(Job{Op: "templates"}, token)
		must(t, err)
		return x.(map[string]templateView)
	}
	base := catalog()["github"]
	if !base.Builtin || base.Custom || base.Action != "github.example" {
		t.Fatal("bad default")
	}
	save := Job{Op: "template.save", Name: "github", Digest: base.Digest, Source: strings.Replace(base.Source, "/user", "/user/repos", 1)}
	for _, j := range []Job{save, {Op: "templates"}, {Op: "template.delete", Name: save.Name, Digest: base.Digest}} {
		if _, err = h.api(j, "cli"); err == nil {
			t.Fatal("client reached dashboard templates")
		}
	}
	bad := save
	bad.Source = "name: incomplete"
	if _, err = h.api(bad, token); err == nil {
		t.Fatal("invalid template saved")
	}
	_, err = h.api(save, token)
	must(t, err)
	if _, err = h.api(save, token); err == nil {
		t.Fatal("stale edit accepted")
	}
	edited := catalog()["github"]
	if !edited.Custom || !edited.Builtin || edited.Target != "https://api.github.com/user/repos" || providers.Templates()["github"] != base.Source {
		t.Fatal("bad override")
	}
	s, _, err := v.read(key[:32])
	must(t, err)
	if s.Templates["github"] != save.Source || s.Actions[base.Action].Source != "" {
		t.Fatal("template became an action or was not persisted")
	}
	reset := Job{Op: "template.delete", Name: "github", Digest: edited.Digest}
	on := true
	_, err = h.api(Job{Op: "ui.verification", Verify: &on, Password: pass}, token)
	must(t, err)
	create := Job{Op: "template.save", Name: "my-script", Source: providers.Templates()["python"]}
	for _, j := range []Job{reset, create} {
		if _, err = h.api(j, token); err == nil {
			t.Fatal("skipped password check")
		}
		j.Password = pass
		_, err = h.api(j, token)
		must(t, err)
	}
	c := catalog()
	if c["github"] != base || !c["my-script"].Custom || c["my-script"].Builtin {
		t.Fatal("incorrect restore or create")
	}
	if _, err = h.api(Job{Op: "template.delete", Name: "github", Digest: base.Digest, Password: pass}, token); err == nil {
		t.Fatal("removed factory template")
	}
}

func TestActionDescriptions(t *testing.T) {
	for name, src := range providers.Templates() {
		a, err := action.Parse(src)
		must(t, err)
		info := describeAction(src)
		if info.Description == "" || info.Description != a.Description || info.Credential != a.Credential {
			t.Errorf("missing description or credential for %s", name)
		}
	}
	src := providers.Templates()["github"]
	a, err := action.Parse(src)
	must(t, err)
	original, err := action.Fingerprint(a, src)
	must(t, err)
	edited := strings.Replace(src, a.Description, "Check the current account", 1)
	newer, err := action.Parse(edited)
	must(t, err)
	digest, err := action.Fingerprint(newer, edited)
	must(t, err)
	if original == digest {
		t.Fatal("editing a description must change the approved snapshot")
	}
}

func TestLegacyActionWithoutDescription(t *testing.T) {
	const origin = "https://example.invalid"
	src := demoSource("legacy", origin)
	for name, ending := range map[string]string{"LF": "\n", "CRLF": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			legacy := strings.ReplaceAll(src, "\n", ending)
			old, err := action.Parse(legacy)
			must(t, err)
			if old.Description != "" || describeAction(legacy).Target != origin+"/user" {
				t.Fatal("old actions must work without an explicit description")
			}
		})
	}
}

func TestProviderCopies(t *testing.T) {
	catalog := providers.Templates()
	delete(catalog, "github")
	if providers.Templates()["github"] == "" {
		t.Fatal("caller modified built-in templates")
	}
}
