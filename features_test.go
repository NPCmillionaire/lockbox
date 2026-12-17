package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func passVault(t *testing.T, dir, pass string) (vault, src string, c *creds) {
	t.Helper()
	src = filepath.Join(dir, "proj")
	makeTree(t, src)
	r, id, err := passKeys(pass)
	must(t, err)
	vault = filepath.Join(dir, "proj"+ext)
	must(t, sealTo(src, vault, []age.Recipient{r}, []age.Identity{id}, archiveOptions{}))
	vh, err := inspectHeader(vault)
	must(t, err)
	return vault, src, &creds{ids: []age.Identity{id}, pass: pass, vh: vh}
}

func vaultNames(t *testing.T, vault string, ids []age.Identity) map[string]bool {
	t.Helper()
	f, err := os.Open(vault)
	must(t, err)
	defer f.Close()
	es, err := listVault(f, ids)
	must(t, err)
	m := map[string]bool{}
	for _, e := range es {
		m[e.Name] = true
	}
	return m
}

func TestAddRemoveVerify(t *testing.T) {
	dir := t.TempDir()
	vault, _, c := passVault(t, dir, "add remove pass")
	recips, verifyIDs, err := relockKeys(c, nil, nil)
	must(t, err)

	extra := filepath.Join(dir, "new.env")
	must(t, os.WriteFile(extra, []byte("TOKEN=1"), 0o600))
	n, err := addToVault(vault, c, recips, verifyIDs, []string{extra}, "docs/env", nil)
	must(t, err)
	if n != 1 {
		t.Fatalf("added %d", n)
	}
	names := vaultNames(t, vault, c.ids)
	if !names["proj/docs/env/new.env"] || !names["proj/docs/"] || !names["proj/a.txt"] {
		t.Fatalf("after add: %v", names)
	}

	// Replacing keeps a single copy.
	must(t, os.WriteFile(extra, []byte("TOKEN=2"), 0o600))
	_, err = addToVault(vault, c, recips, verifyIDs, []string{extra}, "docs/env", nil)
	must(t, err)
	f, _ := os.Open(vault)
	var out strings.Builder
	must(t, catVault(f, c.ids, "docs/env/new.env", &out))
	f.Close()
	if out.String() != "TOKEN=2" {
		t.Fatalf("replace failed: %q", out.String())
	}

	removed, err := removeFromVault(vault, c, recips, verifyIDs, []string{"sub"})
	must(t, err)
	if removed < 2 {
		t.Fatalf("removed %d", removed)
	}
	names = vaultNames(t, vault, c.ids)
	if names["proj/sub/deep/b.bin"] || !names["proj/a.txt"] {
		t.Fatalf("after rm: %v", names)
	}
	if _, err := removeFromVault(vault, c, recips, verifyIDs, []string{"nope"}); err == nil {
		t.Fatal("removing a missing path should fail")
	}
	if _, err := removeFromVault(vault, c, recips, verifyIDs, []string{"../.."}); err == nil {
		t.Fatal("removing everything should be refused")
	}

	f, _ = os.Open(vault)
	entries, _, err := verifyVault(f, c.ids)
	f.Close()
	must(t, err)
	if entries == 0 {
		t.Fatal("verify saw no entries")
	}

	// Flip a byte in the payload: verify must fail.
	b, _ := os.ReadFile(vault)
	b[len(b)-20] ^= 0xff
	bad := filepath.Join(dir, "bad"+ext)
	must(t, os.WriteFile(bad, b, 0o600))
	f, _ = os.Open(bad)
	_, _, err = verifyVault(f, c.ids)
	f.Close()
	if err == nil {
		t.Fatal("verify accepted a corrupted vault")
	}
}

func TestRelockKeysMultiRecipientNeedsR(t *testing.T) {
	a, _ := age.GenerateX25519Identity()
	b, _ := age.GenerateX25519Identity()
	dir := t.TempDir()
	src := filepath.Join(dir, "s")
	makeTree(t, src)
	v := filepath.Join(dir, "v"+ext)
	must(t, sealTo(src, v, []age.Recipient{a.Recipient(), b.Recipient()}, []age.Identity{a}, archiveOptions{}))
	vh, _ := inspectHeader(v)
	if _, _, err := relockKeys(&creds{ids: []age.Identity{a}, vh: vh}, nil, nil); err == nil {
		t.Fatal("multi-recipient vault re-locked without -r")
	}
	single := filepath.Join(dir, "one"+ext)
	must(t, sealTo(src, single, []age.Recipient{a.Recipient()}, []age.Identity{a}, archiveOptions{}))
	vh, _ = inspectHeader(single)
	r, _, err := relockKeys(&creds{ids: []age.Identity{a}, vh: vh}, nil, nil)
	must(t, err)
	if r[0].(*age.X25519Recipient).String() != a.Recipient().String() {
		t.Fatal("re-locked to the wrong key")
	}
}

func TestEditSession(t *testing.T) {
	dir := t.TempDir()
	vault, _, c := passVault(t, dir, "session pass")
	recips, verifyIDs, err := relockKeys(c, nil, nil)
	must(t, err)

	// No changes: vault untouched, temp copy gone.
	before, _ := os.ReadFile(vault)
	s, err := startSession(vault, c.ids, recips, verifyIDs, nil)
	must(t, err)
	out, changed, err := s.save(nil)
	must(t, err)
	if changed || out != vault {
		t.Fatalf("unexpected change: %v %s", changed, out)
	}
	after, _ := os.ReadFile(vault)
	if string(before) != string(after) {
		t.Fatal("vault rewritten without changes")
	}
	if _, err := os.Stat(s.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("session dir not wiped")
	}

	// Edit and save.
	s, err = startSession(vault, c.ids, recips, verifyIDs, nil)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(s.root, "a.txt"), []byte("edited"), 0o644))
	out, changed, err = s.save(nil)
	must(t, err)
	if !changed || out != vault {
		t.Fatalf("save: changed=%v out=%s", changed, out)
	}
	f, _ := os.Open(vault)
	var got strings.Builder
	must(t, catVault(f, c.ids, "a.txt", &got))
	f.Close()
	if got.String() != "edited" {
		t.Fatalf("edit not saved: %q", got.String())
	}

	// Discard leaves the vault alone.
	s, err = startSession(vault, c.ids, recips, verifyIDs, nil)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(s.root, "a.txt"), []byte("nope"), 0o644))
	before, _ = os.ReadFile(vault)
	must(t, s.wipe())
	after, _ = os.ReadFile(vault)
	if string(before) != string(after) {
		t.Fatal("discard changed the vault")
	}
}

func TestDriveSealKeepAndShred(t *testing.T) {
	root := filepath.Join(t.TempDir(), "USB")
	makeTree(t, root)
	must(t, os.MkdirAll(filepath.Join(root, kitDir, "bin"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, kitDir, "bin", "lockbox-x"), []byte("bin"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "old"+ext), []byte("age-encryption.org/v1\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(root, ".DS_Store"), []byte("x"), 0o600))

	plan, err := planDrive(root, "")
	must(t, err)
	if len(plan.items) != 3 { // a.txt, sub, link
		t.Fatalf("plan items: %v", plan.items)
	}
	r, id, _ := passKeys("drive pass")
	recips, verify := []age.Recipient{r}, []age.Identity{id}
	step := func(string) {}

	must(t, sealDrive(plan, recips, verify, false, 1, nil, step))
	if _, err := os.Stat(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal("--keep removed originals")
	}
	names := vaultNames(t, plan.vault, verify)
	if !names["USB/a.txt"] || names["USB/lockbox/"] || names["USB/old.lbx"] || names["USB/.DS_Store"] {
		t.Fatalf("vault contents: %v", names)
	}

	plan, err = planDrive(root, "second"+ext)
	must(t, err)
	must(t, sealDrive(plan, recips, verify, true, 1, nil, step))
	for _, gone := range []string{"a.txt", "sub", "link"} {
		if _, err := os.Lstat(filepath.Join(root, gone)); err == nil {
			t.Fatalf("%s survived shredding", gone)
		}
	}
	for _, kept := range []string{"old" + ext, kitDir, ".DS_Store", "second" + ext} {
		if _, err := os.Lstat(filepath.Join(root, kept)); err != nil {
			t.Fatalf("%s should be kept: %v", kept, err)
		}
	}
	// Public key without a verifying private key must not shred.
	k, _ := age.GenerateX25519Identity()
	must(t, os.WriteFile(filepath.Join(root, "late.txt"), []byte("x"), 0o600))
	plan, _ = planDrive(root, "third"+ext)
	if err := sealDrive(plan, []age.Recipient{k.Recipient()}, nil, true, 1, nil, step); err == nil {
		t.Fatal("unverifiable seal was allowed to shred")
	}
	if st := inspectDrive(root); len(st.vaults) != 3 || st.loose != 1 || len(st.kit) != 1 {
		t.Fatalf("drive state: %+v", st)
	}
}

func TestCheckDriveRootRefusesHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	if err := checkDriveRoot(home); err == nil {
		t.Fatal("home accepted as a drive")
	}
	if err := checkDriveRoot(filepath.Dir(home)); err == nil {
		t.Fatal("home's parent accepted as a drive")
	}
	if err := checkDriveRoot("/"); err == nil {
		t.Fatal("system root accepted as a drive")
	}
}

func TestClipValueAndExtractBinary(t *testing.T) {
	if string(clipValue([]byte("tok\r\n"))) != "tok" || string(clipValue([]byte("a\n\n"))) != "a\n" {
		t.Fatal("clipValue should drop exactly one trailing newline")
	}
	if _, err := extractBinary([]byte("not an archive"), "x.tar.gz", "lockbox"); err == nil {
		t.Fatal("garbage archive accepted")
	}
}
