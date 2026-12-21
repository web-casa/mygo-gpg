package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/vault"
)

func FuzzBackupParse(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"format":"mygogpg-backup","version":1}`))
	f.Add([]byte(`{"format":"mygogpg-backup","version":99}`))
	f.Add([]byte(`{"format":"wrong","version":1,"payload":{"nonce":"AAAA","ciphertext":"BBBB"}}`))
	f.Add([]byte{0x00, 0xff, 0xfe, 0x7b, 0x7d})

	ps, err := vault.NewProfileStore(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	p, err := ps.EnsureDefault()
	if err != nil {
		f.Fatal(err)
	}
	vDir, err := ps.VaultDir(p.ID)
	if err != nil {
		f.Fatal(err)
	}
	store, err := vault.NewStore(p.ID, vDir)
	if err != nil {
		f.Fatal(err)
	}
	work := f.TempDir()

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		path := filepath.Join(work, "fuzz.mygogpg")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return
		}
		_, _ = Restore(RestoreOptions{
			BackupPath:   path,
			TargetStore:  store,
			Mode:         ModeNormal,
			Password:     "Password#2026!",
			SecondFactor: "123456",
		})
	})
}

func FuzzMigrateGPGTools(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"username":"u"}`))
	f.Add([]byte(`{"version":2,"username":"u"}`))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00})

	ps, err := vault.NewProfileStore(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	p, err := ps.EnsureDefault()
	if err != nil {
		f.Fatal(err)
	}
	vDir, err := ps.VaultDir(p.ID)
	if err != nil {
		f.Fatal(err)
	}
	store, err := vault.NewStore(p.ID, vDir)
	if err != nil {
		f.Fatal(err)
	}
	work := f.TempDir()

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _, _ = extractLegacyGPGWhitelist(data, work)
		path := filepath.Join(work, "fuzz.gpgvault")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return
		}
		_, _ = MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
			LegacyBackupPath: path,
			TargetStore:      store,
			Password:         "Password#2026!",
		})
	})
}
