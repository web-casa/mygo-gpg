package apt

import (
	"strings"
	"testing"
)

func TestPiP203Deb822ControlCharAndInjectionDefense(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"bare_cr_in_value", "Package: demo\nVersion: 1.0\rInjected: yes\nArchitecture: amd64\n"},
		{"double_crlf_trailing_cr", "Package: demo\r\r\nVersion: 1.0\nArchitecture: amd64\n"},
		{"nul_byte_in_value", "Package: demo\x00evil\nVersion: 1.0\nArchitecture: amd64\n"},
		{"nul_byte_in_continuation", "Package: demo\nDescription: ok\n bad\x00line\n"},
		{"c0_esc_in_value", "Package: demo\nDescription: \x1b[31mred\n"},
		{"c0_bell_in_value", "Package: demo\nVersion: 1.0\x07\n"},
		{"del_in_value", "Package: demo\nVersion: 1.0\x7f\n"},
		{"c1_control_in_value", "Package: demo\nDescription: ok\u0085evil\n"},
		{"space_in_field_name", "Package Name: demo\nVersion: 1.0\n"},
		{"trailing_space_before_colon", "Package : demo\nVersion: 1.0\n"},
		{"control_in_field_name", "Pack\x01age: demo\nVersion: 1.0\n"},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDeb822([]byte(tc.raw)); err == nil {
				t.Fatalf("PI-P2-03: expected ParseDeb822 to reject %s (%q)", tc.name, tc.raw)
			}
		})
	}

	// Valid multiline deb822 with tab and CRLF endings MUST still parse cleanly.
	valid := "Package: demo\r\nVersion: 1.0-1\r\nArchitecture: amd64\r\nDescription: short\tline\r\n long paragraph\r\n .\r\n second\r\n"
	fields, err := ParseDeb822([]byte(valid))
	if err != nil || len(fields) != 4 {
		t.Fatalf("expected valid deb822 to pass, got fields=%+v err=%v", fields, err)
	}

	// ValidateDebPackageFields rejects unindented newline injection and control chars.
	hostilePkg := DebPackage{
		Package:  "demo",
		Filename: "pool/main/demo_1.0.deb\nSHA256: deadbeef",
		Fields: []DebField{
			{Name: "Package", Value: "demo"},
			{Name: "Description", Value: "ok\nSHA256: forged\r\x00\x1b[31m"},
		},
	}
	if err := ValidateDebPackageFields(hostilePkg); err == nil {
		t.Fatal("PI-P2-03: expected ValidateDebPackageFields to reject hostile Filename")
	}
	hostilePkg.Filename = "pool/main/demo_1.0.deb"
	if err := ValidateDebPackageFields(hostilePkg); err == nil {
		t.Fatal("PI-P2-03: expected ValidateDebPackageFields to reject unindented newline / control chars")
	}

	// Defense-in-depth: RenderPackagesStanza must NEVER emit bare CR, NUL, C0/C1/DEL, or unindented injected header lines.
	rendered := RenderPackagesStanza(DebPackage{
		Filename: "pool/main/demo\r\nInjected: 1\x00.deb",
		Size:     42,
		MD5:      "aa\r\nEvil: 1",
		SHA1:     "bb",
		SHA256:   "cc",
		SHA512:   "dd",
		Fields: []DebField{
			{Name: "Pack\rage:\x00", Value: "demo"},
			{Name: "Description", Value: "ok\nInjected: forged\r\x00\x1b[31m\x7f\u0085\n\nnext"},
		},
	})
	if strings.ContainsAny(rendered, "\r\x00\x1b\x7f") || strings.Contains(rendered, "\u0085") {
		t.Fatalf("PI-P2-03: RenderPackagesStanza leaked disallowed control chars: %q", rendered)
	}
	for i, line := range strings.Split(strings.TrimSuffix(rendered, "\n\n"), "\n") {
		if strings.HasPrefix(line, "Injected:") || strings.HasPrefix(line, "Evil:") {
			t.Fatalf("PI-P2-03: RenderPackagesStanza allowed unindented header injection at line %d: %q\nfull:\n%s", i, line, rendered)
		}
	}
}
