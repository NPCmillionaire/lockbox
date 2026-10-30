package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"golang.org/x/term"
)

const ext = ".lbx"

// sealTo archives src, encrypts it to r, and writes it atomically to out.
// It then decrypts the result with id and checks it matches, so the caller
// can safely destroy the original.
func sealTo(src, out string, r age.Recipient, id age.Identity) error {
	tmp, err := os.CreateTemp(filepath.Dir(out), ".lockbox-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	h := sha256.New()
	enc, err := age.Encrypt(tmp, r)
	if err != nil {
		tmp.Close()
		return err
	}
	if err := writeArchive(io.MultiWriter(enc, h), src); err != nil {
		tmp.Close()
		return err
	}
	if err := enc.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := verify(tmp.Name(), id, h.Sum(nil)); err != nil {
		return fmt.Errorf("verification failed, original left untouched: %w", err)
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists", out)
	}
	return os.Rename(tmp.Name(), out)
}

func verify(path string, id age.Identity, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec, err := age.Decrypt(bufio.NewReader(f), id)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, dec); err != nil {
		return err
	}
	if string(h.Sum(nil)) != string(want) {
		return errors.New("decrypted content does not match")
	}
	return nil
}

// openSealed decrypts src with id and extracts it next to destDir,
// refusing to overwrite. Extraction happens in a temp dir first so a
// wrong key or corrupted file leaves nothing behind.
func openSealed(src io.Reader, id age.Identity, destDir string) (string, error) {
	dec, err := age.Decrypt(bufio.NewReader(src), id)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return "", errors.New("wrong passphrase or key")
		}
		return "", err
	}
	tmp, err := os.MkdirTemp(destDir, ".lockbox-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	top, err := extractArchive(dec, tmp)
	if err != nil {
		return "", err
	}
	final := filepath.Join(destDir, top)
	if _, err := os.Lstat(final); err == nil {
		return "", fmt.Errorf("%s already exists; move it or use -o", final)
	}
	if err := os.Rename(filepath.Join(tmp, top), final); err != nil {
		return "", err
	}
	return final, nil
}

// headerKind reports how an .lbx file is locked, from its plaintext age header.
func headerKind(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "age-encryption.org/") {
		return "", errors.New("not a lockbox file")
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "-> scrypt"):
			return "passphrase", nil
		case strings.HasPrefix(line, "-> X25519"):
			return "share key", nil
		case strings.HasPrefix(line, "---"):
			return "unknown", nil
		}
	}
	return "unknown", nil
}

// --- passphrases ---

func genPassphrase() string {
	b := make([]byte, 20)
	rand.Read(b)
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:min(i+4, len(s))])
	}
	return strings.Join(parts, "-")
}

func readPassphrase(confirm bool) (string, error) {
	if p := os.Getenv("LOCKBOX_PASSPHRASE"); p != "" {
		return p, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("no terminal for passphrase; set LOCKBOX_PASSPHRASE")
	}
	fmt.Fprint(os.Stderr, "Passphrase: ")
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if !confirm {
		return string(p), nil
	}
	if len(p) < 8 {
		return "", errors.New("passphrase must be at least 8 characters (or use --gen)")
	}
	fmt.Fprint(os.Stderr, "Confirm:    ")
	p2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(p) != string(p2) {
		return "", errors.New("passphrases don't match")
	}
	return string(p), nil
}

func passKeys(pass string) (age.Recipient, age.Identity, error) {
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, nil, err
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, nil, err
	}
	return r, id, nil
}
