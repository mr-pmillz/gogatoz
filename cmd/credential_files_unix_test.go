//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func setCredentialFixtureAccess(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialOpensAndValidatesOneFile(t *testing.T) {
	path := writeCredentialFixture(t, "original", "original", 0o600)
	file, err := openPrivateCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	replacement := filepath.Join(filepath.Dir(path), "replacement")
	if err := os.WriteFile(replacement, []byte("replacement"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	if _, err := file.ReadAt(buf[:], 0); err != nil || string(buf[:]) != "original" {
		t.Fatalf("opened descriptor changed after rename: %v", err)
	}
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivateCredential(fifo); err == nil {
		t.Fatal("accepted FIFO as a credential")
	}
}
