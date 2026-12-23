package i18n

import (
	"fmt"
	"strings"
	"testing"
)

type fmtVerb struct {
	argIndex int // 1-based explicit index, or 0 for sequential
	verb     rune
	hasWidth bool
	hasPrec  bool
	raw      string
}

// extractFmtVerbs parses Go fmt.Sprintf directives from s, skipping escaped "%%".
func extractFmtVerbs(s string) ([]fmtVerb, error) {
	var out []fmtVerb
	seq := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		start := i
		i++
		if i >= len(s) {
			return nil, fmt.Errorf("dangling '%%' at end of %q", s)
		}
		if s[i] == '%' {
			continue
		}
		// Flags
		for i < len(s) && strings.ContainsRune("+-# 0", rune(s[i])) {
			i++
		}
		argIdx := 0
		parseBracketIdx := func() (int, bool, error) {
			if i < len(s) && s[i] == '[' {
				j := strings.IndexByte(s[i+1:], ']')
				if j < 0 {
					return 0, false, fmt.Errorf("unclosed '[' in %q", s)
				}
				idxStr := s[i+1 : i+1+j]
				n := 0
				for _, ch := range idxStr {
					if ch < '0' || ch > '9' {
						return 0, false, fmt.Errorf("invalid arg index [%s] in %q", idxStr, s)
					}
					n = n*10 + int(ch-'0')
				}
				if n <= 0 {
					return 0, false, fmt.Errorf("non-positive arg index [%d] in %q", n, s)
				}
				i += j + 2
				return n, true, nil
			}
			return 0, false, nil
		}
		hasWidth := false
		hasPrec := false
		if idx, ok, e := parseBracketIdx(); e != nil {
			return nil, e
		} else if ok {
			argIdx = idx
		}
		// Width
		if i < len(s) && s[i] == '*' {
			hasWidth = true
			i++
		} else {
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				hasWidth = true
				i++
			}
		}
		// Precision
		if i < len(s) && s[i] == '.' {
			hasPrec = true
			i++
			if i < len(s) && s[i] == '*' {
				i++
			} else {
				for i < len(s) && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			}
		}
		if argIdx == 0 {
			if idx, ok, e := parseBracketIdx(); e != nil {
				return nil, e
			} else if ok {
				argIdx = idx
			}
		}
		if i >= len(s) {
			return nil, fmt.Errorf("incomplete format verb in %q", s)
		}
		v := rune(s[i])
		if argIdx == 0 {
			seq++
			argIdx = seq
		} else {
			seq = argIdx
		}
		out = append(out, fmtVerb{
			argIndex: argIdx,
			verb:     v,
			hasWidth: hasWidth,
			hasPrec:  hasPrec,
			raw:      s[start : i+1],
		})
	}
	return out, nil
}

func verbFamily(v rune) string {
	switch v {
	case 's', 'q':
		return "string"
	case 'd', 'b', 'o', 'O', 'x', 'X', 'U', 'c':
		return "int"
	case 'f', 'F', 'e', 'E', 'g', 'G':
		return "float"
	case 't':
		return "bool"
	case 'p':
		return "ptr"
	case 'v', 'T':
		return "any"
	default:
		return "unknown:" + string(v)
	}
}

func sampleArgForFamily(fam string) any {
	switch fam {
	case "string":
		return "sample"
	case "int":
		return 42
	case "float":
		return 3.14
	case "bool":
		return true
	case "ptr":
		x := 1
		return &x
	default:
		return "val"
	}
}

func TestCatalogParity(t *testing.T) {
	all := Catalogs()
	zh := all[LangZH]
	en := all[LangEN]
	if len(zh) == 0 || len(en) == 0 {
		t.Fatal("translation catalogs must not be empty")
	}
	for k, v := range zh {
		if strings.TrimSpace(v) == "" {
			t.Errorf("zh-CN key %q has empty or whitespace-only value", k)
		}
		if _, ok := en[k]; !ok {
			t.Errorf("key %q exists in zh-CN but missing in en-US", k)
		}
	}
	for k, v := range en {
		if strings.TrimSpace(v) == "" {
			t.Errorf("en-US key %q has empty or whitespace-only value", k)
		}
		if _, ok := zh[k]; !ok {
			t.Errorf("key %q exists in en-US but missing in zh-CN", k)
		}
	}
}

func TestCatalogFormatVerbParityAndRender(t *testing.T) {
	all := Catalogs()
	zh := all[LangZH]
	en := all[LangEN]

	for k, zhVal := range zh {
		enVal, ok := en[k]
		if !ok {
			continue // covered by TestCatalogParity
		}
		zhVerbs, err := extractFmtVerbs(zhVal)
		if err != nil {
			t.Errorf("key %q zh-CN invalid format string: %v", k, err)
			continue
		}
		enVerbs, err := extractFmtVerbs(enVal)
		if err != nil {
			t.Errorf("key %q en-US invalid format string: %v", k, err)
			continue
		}
		if len(zhVerbs) != len(enVerbs) {
			t.Errorf("key %q verb count mismatch: zh-CN=%v en-US=%v", k, zhVerbs, enVerbs)
			continue
		}
		if len(zhVerbs) == 0 {
			continue
		}

		zhMap := make(map[int]fmtVerb, len(zhVerbs))
		enMap := make(map[int]fmtVerb, len(enVerbs))
		maxIdx := 0
		for _, v := range zhVerbs {
			zhMap[v.argIndex] = v
			if v.argIndex > maxIdx {
				maxIdx = v.argIndex
			}
		}
		for _, v := range enVerbs {
			enMap[v.argIndex] = v
			if v.argIndex > maxIdx {
				maxIdx = v.argIndex
			}
		}

		args := make([]any, maxIdx)
		for idx := 1; idx <= maxIdx; idx++ {
			zv, zOK := zhMap[idx]
			ev, eOK := enMap[idx]
			if !zOK || !eOK {
				t.Errorf("key %q missing arg index %d (zh=%t en=%t)", k, idx, zOK, eOK)
				args[idx-1] = "fallback"
				continue
			}
			zf, ef := verbFamily(zv.verb), verbFamily(ev.verb)
			if zf != ef {
				t.Errorf("key %q arg %d verb mismatch: zh-CN=%q(%s) vs en-US=%q(%s)", k, idx, zv.raw, zf, ev.raw, ef)
			}
			if strings.HasPrefix(zf, "unknown:") || strings.HasPrefix(ef, "unknown:") {
				t.Errorf("key %q uses unsupported verb: zh=%q en=%q", k, zv.raw, ev.raw)
			}
			args[idx-1] = sampleArgForFamily(zf)
		}

		for _, lang := range []Lang{LangZH, LangEN} {
			got := Tf(lang, k, args...)
			if strings.Contains(got, "%!(") {
				t.Errorf("Tf(%s, %q, %v) produced fmt error marker: %q", lang, k, args, got)
			}
		}
	}
}

func TestNormalizeAndDetectOSLocale(t *testing.T) {
	cases := []struct {
		in   string
		want Lang
	}{
		{"zh", LangZH},
		{"ZH", LangZH},
		{"zh-CN", LangZH},
		{"zh_CN.UTF-8", LangZH},
		{"zh_TW.UTF-8", LangZH},
		{"zh-Hans", LangZH},
		{"zh-Hans-CN", LangZH},
		{"  zh_HK  ", LangZH},
		{"en-US", LangEN},
		{"en_GB.UTF-8", LangEN},
		{"fr-FR", LangEN},
		{"fr_FR.UTF-8", LangEN},
		{"", LangEN},
		{"   ", LangEN},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Explicit mygo tag always takes priority over env vars.
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("LC_MESSAGES", "en_US.UTF-8")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LANGUAGE", "en")
	if got := DetectOSLocale("zh-TW"); got != LangZH {
		t.Errorf("DetectOSLocale(zh-TW) with EN env = %q, want zh-CN", got)
	}
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	if got := DetectOSLocale("en-GB"); got != LangEN {
		t.Errorf("DetectOSLocale(en-GB) with ZH env = %q, want en-US", got)
	}

	// Env var precedence: GNU LANGUAGE (when base locale is not C/POSIX) > LC_ALL > LC_MESSAGES > LANG > fallback LangEN.
	t.Setenv("LANGUAGE", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LC_MESSAGES", "en_US.UTF-8")
	t.Setenv("LANG", "en_US.UTF-8")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LC_ALL priority failed: got %q, want zh-CN", got)
	}

	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "zh_CN.UTF-8")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LC_MESSAGES priority failed: got %q, want zh-CN", got)
	}

	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "zh_SG.UTF-8")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LANG priority failed: got %q, want zh-CN", got)
	}

	// GNU LANGUAGE priority over non-C/POSIX locales.
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LANGUAGE", "zh_CN:en")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LANG=en_US.UTF-8 LANGUAGE=zh_CN:en failed: got %q, want zh-CN", got)
	}

	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("LANGUAGE", "en_US:zh_CN")
	if got := DetectOSLocale(""); got != LangEN {
		t.Errorf("LANG=zh_CN.UTF-8 LANGUAGE=en_US:zh_CN failed: got %q, want en-US", got)
	}

	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LANGUAGE", "fr_FR:zh_TW:en")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LANGUAGE unsupported prefix skip failed: got %q, want zh-CN", got)
	}

	// GNU gettext ignores LANGUAGE when base locale is C or POSIX.
	t.Setenv("LC_ALL", "C")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LANGUAGE", "zh_CN")
	if got := DetectOSLocale(""); got != LangEN {
		t.Errorf("LC_ALL=C LANGUAGE=zh_CN failed: got %q, want en-US", got)
	}

	t.Setenv("LC_ALL", "POSIX")
	t.Setenv("LANGUAGE", "zh_CN")
	if got := DetectOSLocale(""); got != LangEN {
		t.Errorf("LC_ALL=POSIX LANGUAGE=zh_CN failed: got %q, want en-US", got)
	}

	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "C")
	t.Setenv("LANGUAGE", "zh_CN")
	if got := DetectOSLocale(""); got != LangEN {
		t.Errorf("LANG=C LANGUAGE=zh_CN failed: got %q, want en-US", got)
	}

	t.Setenv("LANG", "")
	t.Setenv("LANGUAGE", "zh_CN:en_US")
	if got := DetectOSLocale(""); got != LangZH {
		t.Errorf("LANGUAGE priority failed: got %q, want zh-CN", got)
	}

	t.Setenv("LANGUAGE", "")
	if got := DetectOSLocale("   "); got != LangEN {
		t.Errorf("empty locale fallback failed: got %q, want en-US", got)
	}
}

func TestTFallbackAndTf(t *testing.T) {
	if got := T(LangZH, "nav.keys"); got != "密钥管理" {
		t.Errorf("T(zh-CN, nav.keys) = %q, want %q", got, "密钥管理")
	}
	if got := T(LangEN, "nav.keys"); got != "Keyring" {
		t.Errorf("T(en-US, nav.keys) = %q, want %q", got, "Keyring")
	}
	// Unknown language falls back to en-US.
	if got := T(Lang("jp-JP"), "nav.keys"); got != "Keyring" {
		t.Errorf("T(jp-JP, nav.keys) = %q, want English fallback %q", got, "Keyring")
	}
	// Unknown key falls back to the key string itself.
	if got := T(LangZH, "does.not.exist"); got != "does.not.exist" {
		t.Errorf("T(zh-CN, does.not.exist) = %q, want key itself", got)
	}
	if got := T(Lang("fr-FR"), "also.missing"); got != "also.missing" {
		t.Errorf("T(fr-FR, also.missing) = %q, want key itself", got)
	}
	// Tf formats correctly in both languages.
	if got := Tf(LangEN, "sidebar.clip_clear_in", 30); got != "Clipboard: 30s" {
		t.Errorf("Tf(en-US, sidebar.clip_clear_in, 30) = %q", got)
	}
	if got := Tf(LangZH, "sidebar.clip_clear_in", 30); got != "剪贴板清空：30s" {
		t.Errorf("Tf(zh-CN, sidebar.clip_clear_in, 30) = %q", got)
	}
}
