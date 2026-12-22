package pgp

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

func TestPGPStreamingLargeFileMemoryBound(t *testing.T) {
	sizeMB := 256
	if testing.Short() {
		sizeMB = 16
	}
	totalBytes := int64(sizeMB) << 20

	rec, _, err := GenerateKey(GenerateOptions{Name: "Perf User", Email: "perf@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "payload.bin")
	encPath := filepath.Join(tmp, "payload.bin.gpg")
	decPath := filepath.Join(tmp, "payload.dec")

	// Write pseudo-random/repeating payload in 1 MiB chunks without holding full file in heap.
	f, err := os.Create(inPath)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("STREAM-MEM-BOUND-0123456789ABCDEF"), 32*1024) // ~1 MiB
	var written int64
	for written < totalBytes {
		rem := totalBytes - written
		toWrite := chunk
		if rem < int64(len(toWrite)) {
			toWrite = toWrite[:rem]
		}
		nw, wErr := f.Write(toWrite)
		if wErr != nil {
			_ = f.Close()
			t.Fatal(wErr)
		}
		written += int64(nw)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var before, afterEnc, afterDec runtime.MemStats
	runtime.ReadMemStats(&before)

	maxAlloc := before.HeapAlloc
	trackMem := func(processed int64) {
		if processed%(16<<20) == 0 {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if ms.HeapAlloc > maxAlloc {
				maxAlloc = ms.HeapAlloc
			}
		}
	}

	nEnc, err := EncryptFile(context.Background(), inPath, encPath, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
		Compress:   false,
		OnProgress: trackMem,
	})
	if err != nil || nEnc != totalBytes {
		t.Fatalf("EncryptFile(%dMB) failed: n=%d err=%v", sizeMB, nEnc, err)
	}
	runtime.ReadMemStats(&afterEnc)
	if afterEnc.HeapAlloc > maxAlloc {
		maxAlloc = afterEnc.HeapAlloc
	}

	res, err := DecryptFileSafe(context.Background(), encPath, decPath, DecryptOptions{
		KeyRing:               openpgp.EntityList{ent},
		VerifyKeyRing:         openpgp.EntityList{ent},
		RequireValidSignature: true,
		OnProgress:            trackMem,
	})
	if err != nil || !res.SignatureValid || res.BytesWritten != totalBytes {
		t.Fatalf("DecryptFileSafe(%dMB) failed: res=%+v err=%v", sizeMB, res, err)
	}
	runtime.ReadMemStats(&afterDec)
	if afterDec.HeapAlloc > maxAlloc {
		maxAlloc = afterDec.HeapAlloc
	}

	// Verify decrypted size matches exactly and read first/last chunk.
	decFile, err := os.Open(decPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = decFile.Close() }()
	st, err := decFile.Stat()
	if err != nil || st.Size() != totalBytes {
		t.Fatalf("decrypted file size mismatch: %d vs %d err=%v", st.Size(), totalBytes, err)
	}
	head := make([]byte, 33)
	if _, err := io.ReadFull(decFile, head); err != nil || !bytes.Equal(head, chunk[:33]) {
		t.Fatalf("decrypted header mismatch: err=%v", err)
	}

	const maxGrowthBytes = uint64(64 << 20)
	var delta uint64
	if maxAlloc > before.HeapAlloc {
		delta = maxAlloc - before.HeapAlloc
	}
	t.Logf("streaming %dMB: heap before=%d MiB, peak=%d MiB, delta=%d MiB", sizeMB, before.HeapAlloc>>20, maxAlloc>>20, delta>>20)
	if delta >= maxGrowthBytes {
		t.Fatalf("streaming heap growth too large: %d bytes (limit %d bytes)", delta, maxGrowthBytes)
	}
}
