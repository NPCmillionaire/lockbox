package main

import (
	"os"
	"path/filepath"
	"testing"
)

func mkTree(t *testing.T, name, content string) string {
	d := filepath.Join(t.TempDir(), name)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "a.txt"), []byte(content), 0o644)
	return d
}

func readVol(t *testing.T, f *os.File, size int64, pass string) string {
	v, err := openStashVolume(f, size, pass)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	top, err := extractArchive(v.reader(), out, extractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, top, "a.txt"))
	return string(b)
}

func TestStashRoundTrip(t *testing.T) {
	const size = 8 << 20
	hidden := int64(3 << 20)
	f, _ := os.Create(filepath.Join(t.TempDir(), "c"))
	defer f.Close()
	if err := fillRandom(f, size, nil); err != nil {
		t.Fatal(err)
	}
	dd, sd := mkTree(t, "decoy", "holiday"), mkTree(t, "secret", "real")
	if err := writeStashVolume(f, size, slotDecoy, "decoy-pass", 0, stashEdge, size-stashEdge-hidden, dd); err != nil {
		t.Fatal(err)
	}
	if err := writeStashVolume(f, size, slotSecret, "secret-pass", hidden, size-stashEdge-hidden, size-stashEdge, sd); err != nil {
		t.Fatal(err)
	}
	if g := readVol(t, f, size, "decoy-pass"); g != "holiday" {
		t.Fatal(g)
	}
	if g := readVol(t, f, size, "secret-pass"); g != "real" {
		t.Fatal(g)
	}
	if _, err := openStashVolume(f, size, "nope"); err != errStashAuth {
		t.Fatal("expected auth error", err)
	}
	// rewriting the decoy within its bounds leaves the secret intact
	dd2 := mkTree(t, "decoy2", "changed")
	if err := writeStashVolume(f, size, slotDecoy, "decoy-pass", 0, stashEdge, size-stashEdge-hidden, dd2); err != nil {
		t.Fatal(err)
	}
	if g := readVol(t, f, size, "secret-pass"); g != "real" {
		t.Fatal(g)
	}
	if g := readVol(t, f, size, "decoy-pass"); g != "changed" {
		t.Fatal(g)
	}
	// too large is rejected before touching anything
	big := filepath.Join(t.TempDir(), "big")
	os.MkdirAll(big, 0o755)
	os.WriteFile(filepath.Join(big, "x"), make([]byte, 6<<20), 0o644)
	if err := writeStashVolume(f, size, slotDecoy, "decoy-pass", 0, stashEdge, size-stashEdge-hidden, big); err == nil {
		t.Fatal("expected size error")
	}
	if g := readVol(t, f, size, "decoy-pass"); g != "changed" {
		t.Fatal("decoy damaged", g)
	}
}

func TestStashSizeParse(t *testing.T) {
	for in, want := range map[string]int64{"8G": 8 << 30, "512m": 512 << 20, "50%": 500, "1.5GB": 3 << 29} {
		if got, err := parseStashSize(in, 1000); err != nil || got != want {
			t.Fatalf("%s: %d %v", in, got, err)
		}
	}
}

func TestKeyfileFactor(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "k")
	os.WriteFile(kf, make([]byte, 64), 0o600)
	defer func() { keyfilePath = "" }()
	keyfilePath = ""
	plain, _ := mixKeyfile("pw")
	keyfilePath = kf
	mixed, err := mixKeyfile("pw")
	if err != nil || mixed == plain {
		t.Fatal("keyfile not mixed", err)
	}
	keyfilePath = filepath.Join(dir, "missing")
	if _, err := mixKeyfile("pw"); err == nil {
		t.Fatal("expected error for missing keyfile")
	}
	// secret volume needs the keyfile; decoy does not
	const size = 8 << 20
	h := int64(3 << 20)
	f, _ := os.Create(filepath.Join(dir, "c"))
	defer f.Close()
	fillRandom(f, size, nil)
	keyfilePath = kf
	if err := writeStashVolume(f, size, slotSecret, "sp", h, size-stashEdge-h, size-stashEdge, mkTree(t, "s", "real")); err != nil {
		t.Fatal(err)
	}
	if v, err := tryStashSlot(f, size, slotSecret, "sp"); err != nil || v == nil {
		t.Fatal("should open with keyfile", err)
	}
	keyfilePath = ""
	if v, err := tryStashSlot(f, size, slotSecret, "sp"); err != nil || v != nil {
		t.Fatal("must not open without keyfile")
	}
}
