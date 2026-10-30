package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func makeTree(t *testing.T, root string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello secret"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "sub", "deep", "b.bin"), bytes.Repeat([]byte{7}, 3<<20), 0o600))
	must(t, os.Symlink("a.txt", filepath.Join(root, "link")))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLockUnlockRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "secrets")
	makeTree(t, src)
	out := src + ext

	r, id, err := passKeys("correct horse battery")
	must(t, err)
	must(t, sealTo(src, out, r, id))

	if kind, _ := headerKind(out); kind != "passphrase" {
		t.Fatalf("kind = %q", kind)
	}
	raw, _ := os.ReadFile(out)
	if bytes.Contains(raw, []byte("hello secret")) || bytes.Contains(raw, []byte("a.txt")) {
		t.Fatal("plaintext leaked into .lbx")
	}

	dest := filepath.Join(dir, "restore")
	must(t, os.Mkdir(dest, 0o700))
	f, _ := os.Open(out)
	final, err := openSealed(f, id, dest)
	f.Close()
	must(t, err)

	got, err := os.ReadFile(filepath.Join(final, "a.txt"))
	must(t, err)
	if string(got) != "hello secret" {
		t.Fatalf("got %q", got)
	}
	big, _ := os.ReadFile(filepath.Join(final, "sub", "deep", "b.bin"))
	if len(big) != 3<<20 {
		t.Fatalf("big file len %d", len(big))
	}
	if l, _ := os.Readlink(filepath.Join(final, "link")); l != "a.txt" {
		t.Fatalf("symlink = %q", l)
	}

	// Unlocking again must not overwrite.
	f, _ = os.Open(out)
	_, err = openSealed(f, id, dest)
	f.Close()
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already-exists, got %v", err)
	}
}

func TestWrongPassphraseLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "s")
	makeTree(t, src)
	r, id, _ := passKeys("right passphrase")
	must(t, sealTo(src, src+ext, r, id))

	dest := filepath.Join(dir, "out")
	must(t, os.Mkdir(dest, 0o700))
	_, bad, _ := passKeys("wrong passphrase")
	f, _ := os.Open(src + ext)
	_, err := openSealed(f, bad, dest)
	f.Close()
	if err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
		t.Fatalf("got %v", err)
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestSingleFileLock(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "note.txt")
	must(t, os.WriteFile(src, []byte("just one"), 0o600))
	r, id, _ := passKeys("passphrase123")
	must(t, sealTo(src, src+ext, r, id))
	dest := filepath.Join(dir, "o")
	os.Mkdir(dest, 0o700)
	f, _ := os.Open(src + ext)
	final, err := openSealed(f, id, dest)
	f.Close()
	must(t, err)
	if b, _ := os.ReadFile(final); string(b) != "just one" {
		t.Fatalf("got %q", b)
	}
}

func TestExtractRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "/etc/evil", "ok/../../evil"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
		tw.Write([]byte("x"))
		tw.Close()
		gz.Close()
		if _, err := extractArchive(&buf, t.TempDir()); err == nil {
			t.Errorf("%q: expected rejection", name)
		}
	}
}

func TestOverwriteDestroysContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	orig := bytes.Repeat([]byte("SECRET"), 100000)
	must(t, os.WriteFile(p, orig, 0o600))

	must(t, overwrite(p, int64(len(orig)), 2))
	st, _ := os.Stat(p)
	if st.Size() != 0 {
		t.Fatalf("not truncated: %d", st.Size())
	}
}

func TestShredTree(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "victim")
	makeTree(t, root)
	target := filepath.Join(dir, "keep.txt")
	must(t, os.WriteFile(target, []byte("not mine"), 0o600))
	must(t, os.Symlink(target, filepath.Join(root, "outlink")))
	ro := filepath.Join(root, "readonly")
	must(t, os.WriteFile(ro, []byte("ro"), 0o400))

	plan, err := planShred(root)
	must(t, err)
	must(t, plan.run(1, &bytes.Buffer{}))
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("root still exists: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "not mine" {
		t.Fatal("followed symlink and destroyed target")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("leftovers in parent: %v", ents)
	}
}

func TestRefuseDangerous(t *testing.T) {
	home, _ := os.UserHomeDir()
	for _, p := range []string{"/", home} {
		if _, err := planShred(p); err == nil {
			t.Errorf("%s: expected refusal", p)
		}
	}
}

func TestShareLocalRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	makeTree(t, src)
	key, _ := age.GenerateX25519Identity()
	blob := filepath.Join(dir, "x"+ext)
	must(t, sealTo(src, blob, key.Recipient(), key))

	urls := make(chan string, 1)
	errc := make(chan error, 1)
	go func() {
		errc <- serveLocal(blob, "127.0.0.1:0", 1, func(u []string) {
			// The server prints LAN IPs; the test binds loopback.
			s := u[0]
			i := strings.Index(s[len("http://"):], "/")
			urls <- "http://" + addrOf(s) + s[len("http://")+i:]
		})
	}()
	link := buildShareLink(<-urls, key)
	if !strings.Contains(link, "#AGE-SECRET-KEY-") {
		t.Fatalf("link missing key: %s", link)
	}

	f, k, err := fetchLink(link)
	must(t, err)
	id, err := age.ParseX25519Identity(k)
	must(t, err)
	dest := filepath.Join(dir, "got")
	os.Mkdir(dest, 0o700)
	final, err := openSealed(f, id, dest)
	f.Close()
	must(t, err)
	if b, _ := os.ReadFile(filepath.Join(final, "a.txt")); string(b) != "hello secret" {
		t.Fatalf("got %q", b)
	}

	select {
	case err := <-errc:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after 1 download")
	}
	// Second download must fail.
	if _, err := http.Get(strings.SplitN(link, "#", 2)[0]); err == nil {
		t.Fatal("server still serving")
	}
}

// addrOf maps whatever LAN IP the server printed back to 127.0.0.1:port.
func addrOf(u string) string {
	hostport := strings.SplitN(u[len("http://"):], "/", 2)[0]
	i := strings.LastIndex(hostport, ":")
	return "127.0.0.1" + hostport[i:]
}
