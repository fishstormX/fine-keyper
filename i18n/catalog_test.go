package i18n

import "testing"

func TestLanguageSelection(t *testing.T) {
	for tag, want := range map[string]string{"zh-Hans-CN": "zh", "ja_JP.UTF-8": "ja", "ko-KR": "ko", "es-MX": "es", "fr_CA": "fr", "C.UTF-8": "en", "de": "en", "": "en"} {
		if Language(tag) != want {
			t.Errorf("language(%q) != %q", tag, want)
		}
	}
	if Language("de", "fr-CH", "en") != "fr" {
		t.Fatal("ignored preferred language order")
	}
}
