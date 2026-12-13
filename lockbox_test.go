package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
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
	must(t, sealTo(src, out, []age.Recipient{r}, []age.Identity{id}, archiveOptions{}))

	if kind, _ := headerKind(out); kind != "passphrase" {
		t.Fatalf("kind = %q", kind)
	}
	raw, _ := os.ReadFile(out)
	if bytes.Contains(raw, []byte("hello secret")) || bytes.Contains(raw, []byte("a.txt")) {
		t.Fatal("plaintext leaked into .lbx")
	}

	// Unlock into a directory that does not exist yet (verifies auto-mkdir).
	dest := filepath.Join(dir, "restore", "nested")
	f, _ := os.Open(out)
	final, err := openSealed(f, []age.Identity{id}, dest, extractOptions{})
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
	_, err = openSealed(f, []age.Identity{id}, dest, extractOptions{})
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
	must(t, sealTo(src, src+ext, []age.Recipient{r}, []age.Identity{id}, archiveOptions{}))

	dest := filepath.Join(dir, "out")
	must(t, os.Mkdir(dest, 0o700))
	_, bad, _ := passKeys("wrong passphrase")
	f, _ := os.Open(src + ext)
	_, err := openSealed(f, []age.Identity{bad}, dest, extractOptions{})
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
	must(t, sealTo(src, src+ext, []age.Recipient{r}, []age.Identity{id}, archiveOptions{}))
	dest := filepath.Join(dir, "o")
	f, _ := os.Open(src + ext)
	final, err := openSealed(f, []age.Identity{id}, dest, extractOptions{})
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
		if _, err := extractArchive(&buf, t.TempDir(), extractOptions{}); err == nil {
			t.Errorf("%q: expected rejection", name)
		}
	}
}

func TestExtractRejectsEscapingSymlinks(t *testing.T) {
	cases := []struct {
		name   string
		target string
		wantOK bool
	}{
		{"vault/ok", "a.txt", true},
		{"vault/sub/ok2", "../a.txt", true},
		{"vault/abs", "/etc/passwd", false},
		{"vault/esc", "../../outside", false},
		{"vault/sub/esc2", "../../outside", false},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		tw.WriteHeader(&tar.Header{Name: "vault/", Mode: 0o755, Typeflag: tar.TypeDir})
		tw.WriteHeader(&tar.Header{Name: tc.name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: tc.target})
		tw.Close()
		gz.Close()
		_, err := extractArchive(&buf, t.TempDir(), extractOptions{})
		if tc.wantOK && err != nil {
			t.Errorf("%s -> %s: unexpected error: %v", tc.name, tc.target, err)
		}
		if !tc.wantOK && err == nil {
			t.Errorf("%s -> %s: expected rejection", tc.name, tc.target)
		}
	}
}

func TestExtractEnforcesDecompressionBombLimit(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := bytes.Repeat([]byte("A"), 2<<20) // 2 MiB
	tw.WriteHeader(&tar.Header{Name: "bomb/big.bin", Mode: 0o644, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	tw.Write(payload)
	tw.Close()
	gz.Close()

	_, err := extractArchive(&buf, t.TempDir(), extractOptions{MaxBytes: 512 << 10}) // 512 KiB cap
	if err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected size limit error, got %v", err)
	}
}

func TestExcludeAndGitignore(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	must(t, os.MkdirAll(filepath.Join(src, "node_modules", "pkg"), 0o755))
	must(t, os.MkdirAll(filepath.Join(src, "keep"), 0o755))
	must(t, os.WriteFile(filepath.Join(src, ".gitignore"), []byte("*.log\nnode_modules/\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(src, "debug.log"), []byte("ignore me"), 0o644))
	must(t, os.WriteFile(filepath.Join(src, "node_modules", "pkg", "index.js"), []byte("big"), 0o644))
	must(t, os.WriteFile(filepath.Join(src, "secret.tmp"), []byte("exclude me"), 0o644))
	must(t, os.WriteFile(filepath.Join(src, "keep", "main.go"), []byte("package main"), 0o644))

	key, _ := age.GenerateX25519Identity()
	out := src + ext
	must(t, sealTo(src, out, []age.Recipient{key.Recipient()}, []age.Identity{key}, archiveOptions{
		Excludes:     []string{"*.tmp"},
		UseGitignore: true,
	}))

	f, _ := os.Open(out)
	entries, err := listVault(f, []age.Identity{key})
	f.Close()
	must(t, err)

	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["proj/keep/main.go"] {
		t.Fatalf("expected proj/keep/main.go, got %v", names)
	}
	for _, bad := range []string{"proj/debug.log", "proj/secret.tmp", "proj/node_modules/pkg/index.js"} {
		if names[bad] {
			t.Fatalf("expected %s to be excluded", bad)
		}
	}
}

func TestListCatAndPartialUnlock(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "vault")
	must(t, os.MkdirAll(filepath.Join(src, "keys"), 0o755))
	must(t, os.WriteFile(filepath.Join(src, "readme.txt"), []byte("top file"), 0o644))
	must(t, os.WriteFile(filepath.Join(src, "keys", "api.key"), []byte("sk-live-12345"), 0o600))

	key, _ := age.GenerateX25519Identity()
	out := src + ext
	must(t, sealTo(src, out, []age.Recipient{key.Recipient()}, []age.Identity{key}, archiveOptions{}))

	// ls
	f, _ := os.Open(out)
	entries, err := listVault(f, []age.Identity{key})
	f.Close()
	must(t, err)
	if len(entries) < 3 {
		t.Fatalf("expected >=3 entries, got %d", len(entries))
	}

	// cat (both relative and full path)
	for _, query := range []string{"keys/api.key", "vault/keys/api.key"} {
		f, _ = os.Open(out)
		var buf bytes.Buffer
		must(t, catVault(f, []age.Identity{key}, query, &buf))
		f.Close()
		if buf.String() != "sk-live-12345" {
			t.Fatalf("cat(%q) = %q", query, buf.String())
		}
	}

	// Partial unlock (--file)
	dest := filepath.Join(dir, "partial")
	f, _ = os.Open(out)
	final, err := openSealed(f, []age.Identity{key}, dest, extractOptions{OnlyFiles: []string{"keys/api.key"}})
	f.Close()
	must(t, err)
	if b, err := os.ReadFile(filepath.Join(final, "keys", "api.key")); err != nil || string(b) != "sk-live-12345" {
		t.Fatalf("partial extract failed: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(final, "readme.txt")); !os.IsNotExist(err) {
		t.Fatal("readme.txt should not have been extracted")
	}
}

func TestRekeyInPlaceAndToPublicKey(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "data")
	must(t, os.Mkdir(src, 0o755))
	must(t, os.WriteFile(filepath.Join(src, "secret.txt"), []byte("rotate me"), 0o600))
	vault := src + ext

	// Lock with key1
	k1, _ := age.GenerateX25519Identity()
	must(t, sealTo(src, vault, []age.Recipient{k1.Recipient()}, []age.Identity{k1}, archiveOptions{}))

	// Rekey in-place to k2 + k3
	k2, _ := age.GenerateX25519Identity()
	k3, _ := age.GenerateX25519Identity()
	must(t, rekeyVault(vault, vault, []age.Identity{k1}, []age.Recipient{k2.Recipient(), k3.Recipient()}, []age.Identity{k2}, nil))

	// Old key must fail
	f, _ := os.Open(vault)
	_, err := listVault(f, []age.Identity{k1})
	f.Close()
	if err == nil {
		t.Fatal("old key should no longer decrypt rekeyed vault")
	}

	// Both new keys work
	for _, k := range []age.Identity{k2, k3} {
		f, _ = os.Open(vault)
		var buf bytes.Buffer
		must(t, catVault(f, []age.Identity{k}, "secret.txt", &buf))
		f.Close()
		if buf.String() != "rotate me" {
			t.Fatalf("got %q", buf.String())
		}
	}
}

func TestMultiRecipientSSHAndPostQuantum(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "doc.txt")
	must(t, os.WriteFile(src, []byte("quantum safe"), 0o600))

	// 1. Post-quantum hybrid keygen + lock + unlock
	pqKeyPath := filepath.Join(dir, "pq.key")
	pub, _, err := generateKeyFile(pqKeyPath, true, false)
	must(t, err)
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Fatalf("expected age1pq1 pubkey, got %q", pub)
	}
	recs, err := parseRecipientArg(pub)
	must(t, err)
	pqVault := filepath.Join(dir, "pq.lbx")
	ids, err := loadIdentities([]string{pqKeyPath})
	must(t, err)
	must(t, sealTo(src, pqVault, recs, ids, archiveOptions{}))

	vh, err := inspectHeader(pqVault)
	must(t, err)
	if len(vh.Recipients) != 1 || vh.Recipients[0].Type != "mlkem768x25519" {
		t.Fatalf("unexpected header: %+v", vh)
	}
	f, _ := os.Open(pqVault)
	var out bytes.Buffer
	must(t, catVault(f, ids, "doc.txt", &out))
	f.Close()
	if out.String() != "quantum safe" {
		t.Fatalf("got %q", out.String())
	}

	// 2. SSH Ed25519 key + X25519 multi-recipient
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	sshPub, err := ssh.NewPublicKey(pubEd)
	must(t, err)
	sshPubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	sshRec, err := agessh.ParseRecipient(sshPubLine)
	must(t, err)
	pemBlock, err := ssh.MarshalPrivateKey(privEd, "")
	must(t, err)
	sshPrivPath := filepath.Join(dir, "id_ed25519")
	must(t, os.WriteFile(sshPrivPath, pem.EncodeToMemory(pemBlock), 0o600))

	xKey, _ := age.GenerateX25519Identity()
	multiVault := filepath.Join(dir, "multi.lbx")
	must(t, sealTo(src, multiVault, []age.Recipient{sshRec, xKey.Recipient()}, []age.Identity{xKey}, archiveOptions{}))

	sshIDs, err := loadIdentities([]string{sshPrivPath})
	must(t, err)
	f, _ = os.Open(multiVault)
	out.Reset()
	must(t, catVault(f, sshIDs, "doc.txt", &out))
	f.Close()
	if out.String() != "quantum safe" {
		t.Fatalf("SSH unlock got %q", out.String())
	}
}

func TestDicewareWordlist(t *testing.T) {
	if len(dicewareWords) != 2048 {
		t.Fatalf("expected 2048 words, got %d", len(dicewareWords))
	}
	seen := make(map[string]bool, 2048)
	for _, w := range dicewareWords {
		if len(w) != 5 || seen[w] {
			t.Fatalf("bad or duplicate word %q", w)
		}
		seen[w] = true
	}
	p := genPassphrase(6)
	parts := strings.Split(p, "-")
	if len(parts) != 6 {
		t.Fatalf("expected 6 words, got %q", p)
	}
}

func TestQREncoder(t *testing.T) {
	for _, s := range []string{
		"https://example.com",
		"http://192.168.1.42:8787/0123456789abcdef0123456789abcdef#AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
	} {
		m, err := encodeQR(s)
		must(t, err)
		// Top-left finder pattern center (3,3) must be dark, separator (7,0) must be light.
		if !m.mod[3][3] || m.mod[7][0] {
			t.Fatalf("invalid finder pattern for %q", s)
		}
		rendered, err := renderQRTerminal(s)
		must(t, err)
		if !strings.Contains(rendered, "█") && !strings.Contains(rendered, "▀") {
			t.Fatal("rendered QR missing block characters")
		}
	}
}

func TestHTMLDropAndBrowserDecryptor(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "drop")
	must(t, os.MkdirAll(filepath.Join(src, "nested"), 0o755))
	must(t, os.WriteFile(filepath.Join(src, "hello.txt"), []byte("browser decrypted ok!"), 0o644))
	// Multi-chunk (>64 KiB) binary to verify STREAM chunk counter & final flag!
	big := bytes.Repeat([]byte("0123456789ABCDEF"), 9000) // 144 KiB = 3 chunks
	must(t, os.WriteFile(filepath.Join(src, "nested", "big.dat"), big, 0o644))

	key, err := age.GenerateX25519Identity()
	must(t, err)
	blob := filepath.Join(dir, "drop.lbx")
	must(t, sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, archiveOptions{}))

	htmlPath := filepath.Join(dir, "drop.html")
	must(t, writeHTMLDrop(blob, htmlPath, "drop"))
	htmlBytes, err := os.ReadFile(htmlPath)
	must(t, err)
	if !bytes.Contains(htmlBytes, []byte(`id="lbx-data"`)) {
		t.Fatal("HTML drop missing embedded payload")
	}

	// If node is installed, execute the EXACT embedded browser JS crypto against the
	// real Go-encrypted .lbx to verify byte-for-byte age v1 + gzip + tar interop!
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping browser JS crypto execution test")
	}
	scriptStart := strings.Index(string(htmlBytes), "<script>\n")
	uiMarker := strings.Index(string(htmlBytes), "// --- UI wiring ---")
	if scriptStart < 0 || uiMarker < 0 {
		t.Fatal("failed to locate JS crypto block in HTML")
	}
	jsCrypto := string(htmlBytes)[scriptStart+len("<script>\n") : uiMarker]
	harness := jsCrypto + `
const fs = require("fs");
(async () => {
  const ct = new Uint8Array(fs.readFileSync(process.argv[2]));
  const tgz = decryptAgeX25519(ct, process.argv[3]);
  const tar = await gunzip(tgz);
  const files = parseTar(tar);
  const byName = Object.fromEntries(files.map(f => [f.name, Buffer.from(f.data)]));
  if (byName["drop/hello.txt"].toString("utf8") !== "browser decrypted ok!") {
    throw new Error("hello.txt mismatch");
  }
  if (byName["drop/nested/big.dat"].length !== 144000) {
    throw new Error("big.dat length mismatch: " + byName["drop/nested/big.dat"].length);
  }
  console.log("JS_DECRYPT_OK:" + files.length);
})().catch(e => { console.error(e); process.exit(1); });
`
	jsFile := filepath.Join(dir, "verify.js")
	must(t, os.WriteFile(jsFile, []byte(harness), 0o600))
	cmd := exec.Command(nodeBin, jsFile, blob, key.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("browser JS decryptor failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "JS_DECRYPT_OK:2") {
		t.Fatalf("unexpected node output: %s", string(out))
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
	// Read-only subdirectory with a file inside!
	roDir := filepath.Join(root, "rodir")
	must(t, os.Mkdir(roDir, 0o700))
	must(t, os.WriteFile(filepath.Join(roDir, "locked.txt"), []byte("inside ro dir"), 0o400))
	must(t, os.Chmod(roDir, 0o500))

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

func TestShareLocalRoundTripAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	makeTree(t, src)
	key, _ := age.GenerateX25519Identity()
	blob := filepath.Join(dir, "x"+ext)
	must(t, sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, archiveOptions{}))

	ready := make(chan localShareInfo, 1)
	errc := make(chan error, 1)
	go func() {
		errc <- serveLocal(blob, "127.0.0.1:0", 1, true, "proj", []string{"127.0.0.1"}, func(info localShareInfo) {
			ready <- info
		})
	}()
	info := <-ready
	if len(info.RawURLs) == 0 || len(info.WebURLs) == 0 {
		t.Fatalf("missing URLs: %+v", info)
	}

	// Browser decryptor route should return HTML without consuming a blob download slot.
	resp, err := http.Get(info.WebURLs[0])
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skip("sandbox blocks local TCP connections")
		}
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("decryptAgeX25519")) {
		t.Fatalf("unexpected web UI response: %d", resp.StatusCode)
	}

	// Fire 5 concurrent downloads against --downloads 1; exactly 1 must succeed.
	link := buildShareLink(info.RawURLs[0], key)
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	var gotFile *os.File
	var gotKey string
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, k, err := fetchLink(link, 0, nil)
			if err == nil {
				mu.Lock()
				okCount++
				gotFile = f
				gotKey = k
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("expected exactly 1 successful download, got %d", okCount)
	}
	defer gotFile.Close()

	id, err := age.ParseX25519Identity(gotKey)
	must(t, err)
	dest := filepath.Join(dir, "got")
	final, err := openSealed(gotFile, []age.Identity{id}, dest, extractOptions{})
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
}
