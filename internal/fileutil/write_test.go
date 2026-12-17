package fileutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveSavePathNumbersConflicts(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "awg-warp.conf")

	p0, err := ResolveSavePath(base, false)
	if err != nil || p0 != base {
		t.Fatalf("expected %s, got %s (%v)", base, p0, err)
	}
	if err := WriteFileAtomic(p0, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}

	p1, err := ResolveSavePath(base, false)
	if err != nil || filepath.Base(p1) != "awg-warp-1.conf" {
		t.Fatalf("expected awg-warp-1.conf, got %s (%v)", p1, err)
	}
	if strings.ContainsAny(filepath.Base(p1), "() ") {
		t.Fatalf("suffix must remain AmneziaWG-safe, got %s", p1)
	}
	if err := WriteFileAtomic(p1, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}

	p2, err := ResolveSavePath(base, false)
	if err != nil || filepath.Base(p2) != "awg-warp-2.conf" {
		t.Fatalf("expected awg-warp-2.conf, got %s (%v)", p2, err)
	}

	pOv, err := ResolveSavePath(base, true)
	if err != nil || pOv != base {
		t.Fatalf("expected overwrite path %s, got %s (%v)", base, pOv, err)
	}
	got, err := os.ReadFile(base)
	if err != nil || string(got) != "first" {
		t.Fatalf("expected original file untouched, got %q (%v)", got, err)
	}
}
