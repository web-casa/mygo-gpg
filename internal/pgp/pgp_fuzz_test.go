package pgp

import (
	"bytes"
	"context"
	"testing"
)

func FuzzPGPDecryptVerify(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("-----BEGIN PGP MESSAGE-----\n\ngarbage\n-----END PGP MESSAGE-----\n"))
	f.Add([]byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhello\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"))
	f.Add([]byte("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"))
	f.Add([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"))
	f.Add([]byte{0xc3, 0x0d, 0x04, 0x09, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x99, 0x01, 0x0d, 0x04})

	rec, _, err := GenerateKey(GenerateOptions{Name: "Fuzz Key", Email: "fuzz@example.com", Preset: PresetEd25519})
	if err != nil {
		f.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		f.Fatal(err)
	}
	pub, _ := ExportPublicKey(*rec, true)
	f.Add(pub)
	if enc, err := EncryptText(context.Background(), "seed plaintext", EncryptOptions{Recipients: nil, SymmetricPassphrase: "seed"}); err == nil {
		f.Add([]byte(enc))
	}

	kr, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
	if err != nil {
		f.Fatal(err)
	}
	decOpts := DecryptOptions{
		KeyRing:             append(kr[:0:0], ent),
		SymmetricPassphrase: "seed",
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _, _ = DecryptText(context.Background(), data, decOpts)
		_, _ = VerifyDetached(bytes.NewReader(data), bytes.NewReader(data), kr)
		_, _ = VerifyCleartext(data, kr)
		_, _ = ParseKeyMaterial(data, SourceImported, false)
		_, _ = ReadPublicEntityFromBytes(bytes.NewReader(data))
	})
}
