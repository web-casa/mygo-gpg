package apt

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzAPTInspectDeb(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(arMagicHeader))
	f.Add([]byte(arMagicHeader + "debian-binary/  0           0     0     644     4         `\n2.0\n"))
	f.Add([]byte("not an ar archive at all"))
	f.Add(buildSyntheticDeb(f, "control.tar.gz", "Package: fuzz\nVersion: 1.0\nArchitecture: amd64\n", true))
	f.Add(buildSyntheticDeb(f, "control.tar.xz", "Package: fuzzxz\nVersion: 1.0\nArchitecture: arm64\n", true))
	f.Add(buildSyntheticDeb(f, "control.tar.zst", "Package: fuzzzst\nVersion: 1.0\nArchitecture: all\n", true))

	work := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = ParseDeb822(data)
		p := filepath.Join(work, "fuzz.deb")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return
		}
		_, _ = InspectDeb(p)
	})
}
