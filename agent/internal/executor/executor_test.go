package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFileSHA256(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.bin")
	payload := []byte("lux-agent-verified-artifact")
	if err := os.WriteFile(p, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	if err := VerifyFileSHA256(p, hexSum); err != nil {
		t.Fatalf("expected valid hash, got error: %v", err)
	}
	if err := VerifyFileSHA256(p, "deadbeef"); err == nil {
		t.Fatal("expected mismatch error, got nil")
	}
}
