package rpm

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func FuzzRPMParseVerify(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte{0xed, 0xab, 0xee, 0xdb, 0x03, 0x00})
	f.Add([]byte{0xed, 0xab, 0xee, 0xdb, 0x04, 0x00})
	f.Add([]byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04})
	f.Add(makeSyntheticRPM(3, map[int]headerEntry{
		mainTagName:    makeStringEntry("fuzz"),
		mainTagVersion: makeStringEntry("1.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	}, nil, []byte("payload")))
	f.Add(makeSyntheticRPM(4, map[int]headerEntry{
		mainTagName:    makeStringEntry("fuzzv6"),
		mainTagVersion: makeStringEntry("2.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	}, nil, []byte("payload6")))

	work := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _, _, _, _ = parseRPMHeaders(bytes.NewReader(data))
		_, _ = parseSinglePGPSignature(data)
		path := filepath.Join(work, "fuzz.rpm")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return
		}
		_, _ = VerifyFile(context.Background(), path, nil)
	})
}
