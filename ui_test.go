package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestBrowserLinkWorksWithFetch(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	makeTree(t, src)
	key, _ := age.GenerateX25519Identity()
	blob := filepath.Join(dir, "x"+ext)
	must(t, sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, archiveOptions{}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan localShareInfo, 1)
	errc := make(chan error, 1)
	go func() {
		errc <- serveLocalCtx(ctx, blob, "127.0.0.1:0", 1, true, "proj", []string{"127.0.0.1"}, func(info localShareInfo) { ready <- info })
	}()
	info := <-ready
	f, k, err := fetchLink(buildShareLink(info.WebURLs[0], key), 0, nil)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skip("sandbox blocks local TCP connections")
		}
		t.Fatal(err)
	}
	defer f.Close()
	id, err := age.ParseX25519Identity(k)
	must(t, err)
	final, err := openSealed(f, []age.Identity{id}, filepath.Join(dir, "got"), extractOptions{})
	must(t, err)
	if b, _ := os.ReadFile(filepath.Join(final, "a.txt")); string(b) != "hello secret" {
		t.Fatalf("got %q", b)
	}
	select {
	case err := <-errc:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after the download")
	}
}

func TestServeLocalStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	blob := filepath.Join(dir, "x"+ext)
	must(t, os.WriteFile(blob, []byte("age-encryption.org/v1\n"), 0o600))
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- serveLocalCtx(ctx, blob, "127.0.0.1:0", 1, false, "x", []string{"127.0.0.1"}, func(localShareInfo) { cancel() })
	}()
	select {
	case err := <-errc:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server ignored cancellation")
	}
}

func TestPreviewVault(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	makeTree(t, src)
	r, id, err := passKeys("correct horse battery")
	must(t, err)
	vault := filepath.Join(dir, "v"+ext)
	must(t, sealTo(src, vault, []age.Recipient{r}, []age.Identity{id}, archiveOptions{}))

	f, err := os.Open(vault)
	must(t, err)
	defer f.Close()
	entries, data, err := previewVault(f, []age.Identity{id})
	must(t, err)
	if len(entries) < 4 {
		t.Fatalf("expected entries, got %d", len(entries))
	}
	if string(data["proj/a.txt"]) != "hello secret" {
		t.Fatalf("preview of a.txt = %q", data["proj/a.txt"])
	}
	if got := len(data["proj/sub/deep/b.bin"]); got != 256<<10 {
		t.Fatalf("large file preview should be capped at 256 KiB, got %d", got)
	}

	f2, _ := os.Open(vault)
	defer f2.Close()
	_, bad, _ := passKeys("wrong wrong wrong")
	if _, _, err := previewVault(f2, []age.Identity{bad}); !errors.Is(err, errWrongKey) {
		t.Fatalf("expected errWrongKey, got %v", err)
	}
}

func TestParseKeys(t *testing.T) {
	got := parseKeys([]byte("a\x1b[A\x1b[B\r\x7f\x1b\x03\x1b[5~é"))
	want := []keyEv{{k: kRune, r: 'a'}, {k: kUp}, {k: kDown}, {k: kEnter}, {k: kBackspace}, {k: kEsc}, {k: kCtrlC}, {k: kPgUp}, {k: kRune, r: 'é'}}
	if len(got) != len(want) {
		t.Fatalf("got %d keys %+v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("key %d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestCleanTextStripsEscapes(t *testing.T) {
	in := "evil\x1b]52;c;AAAA\x07name\x1b[2J‮"
	out := cleanText(in)
	if strings.ContainsAny(out, "\x1b\x07‮") {
		t.Fatalf("control characters survived: %q", out)
	}
}

func TestVisibleLenAndClip(t *testing.T) {
	s := painter(true).paint(sAccent, "hello") + " world"
	if n := visibleLen(s); n != 11 {
		t.Fatalf("visibleLen = %d", n)
	}
	if c := clipANSI(s, 7); visibleLen(c) != 7 {
		t.Fatalf("clipANSI visible = %d (%q)", visibleLen(c), c)
	}
	if got := wrapHard("abcdefgh", 3); strings.Join(got, "|") != "abc|def|gh" {
		t.Fatalf("wrapHard = %v", got)
	}
}

func TestStrengthEstimate(t *testing.T) {
	if b := estimateBits("aaaaaaaa"); b >= 40 {
		t.Fatalf("repeated chars should be weak, got %.0f", b)
	}
	if b := estimateBits(genPassphrase(6)); b < 60 {
		t.Fatalf("diceware 6 words should be >= 60 bits, got %.0f", b)
	}
}

func TestSuggestAndUsageErrors(t *testing.T) {
	for in, want := range map[string]string{"lok": "lock", "unlok": "unlock", "shr": "shred", "zzzzzz": ""} {
		if got := suggest(in); got != want {
			t.Errorf("suggest(%q) = %q, want %q", in, got, want)
		}
	}
	fs := newFlags("lock")
	if _, err := parse(fs, nil, 1); err == nil || !strings.Contains(err.Error(), "needs <path>") {
		t.Fatalf("missing arg error = %v", err)
	}
	fs = newFlags("lock")
	if _, err := parse(fs, []string{"-h"}, 1); !errors.Is(err, errHelpShown) {
		t.Fatalf("-h should show help, got %v", err)
	}
	fs = newFlags("lock")
	fs.Bool("gen", false, "")
	var ue *usageError
	if _, err := parse(fs, []string{"--nope", "x"}, 1); !errors.As(err, &ue) {
		t.Fatalf("bad flag should be a usage error, got %v", err)
	}
}
