package i18n

import "testing"

func TestCatalogParity(t *testing.T) {
	zh := catalogs[LangZH]
	en := catalogs[LangEN]
	if len(zh) == 0 || len(en) == 0 {
		t.Fatal("translation catalogs must not be empty")
	}
	for k, v := range zh {
		if v == "" {
			t.Errorf("zh-CN key %q has empty value", k)
		}
		if _, ok := en[k]; !ok {
			t.Errorf("key %q exists in zh-CN but missing in en-US", k)
		}
	}
	for k, v := range en {
		if v == "" {
			t.Errorf("en-US key %q has empty value", k)
		}
		if _, ok := zh[k]; !ok {
			t.Errorf("key %q exists in en-US but missing in zh-CN", k)
		}
	}
}

func TestNormalizeAndDetect(t *testing.T) {
	cases := []struct {
		in   string
		want Lang
	}{
		{"zh-CN", LangZH},
		{"zh_CN.UTF-8", LangZH},
		{"zh-Hans-CN", LangZH},
		{"ZH", LangZH},
		{"en-US", LangEN},
		{"fr_FR.UTF-8", LangEN},
		{"", LangEN},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := DetectOSLocale("zh-TW"); got != LangZH {
		t.Errorf("DetectOSLocale(zh-TW) = %q, want zh-CN", got)
	}
	if got := DetectOSLocale("en-GB"); got != LangEN {
		t.Errorf("DetectOSLocale(en-GB) = %q, want en-US", got)
	}
}
