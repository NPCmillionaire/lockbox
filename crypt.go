package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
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

var errWrongKey = errors.New("wrong passphrase or key")

// sealTo archives src, encrypts it to recipients, and writes it atomically to out.
// If verifyIDs is non-empty, it decrypts the result and checks its SHA-256 matches
// the plaintext stream before renaming into place.
func sealTo(src, out string, recipients []age.Recipient, verifyIDs []age.Identity, opts archiveOptions) error {
	if len(recipients) == 0 {
		return errors.New("no recipients specified")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".lockbox-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	h := sha256.New()
	enc, err := age.Encrypt(tmp, recipients...)
	if err != nil {
		tmp.Close()
		return err
	}
	if err := writeArchive(io.MultiWriter(enc, h), src, opts); err != nil {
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

	if len(verifyIDs) > 0 {
		if err := verify(tmp.Name(), verifyIDs, h.Sum(nil)); err != nil {
			return fmt.Errorf("verification failed, original left untouched: %w", err)
		}
	} else {
		// Public-key-only lock without a local private key: verify header framing.
		if _, err := inspectHeader(tmp.Name()); err != nil {
			return fmt.Errorf("header verification failed: %w", err)
		}
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists", out)
	}
	return os.Rename(tmp.Name(), out)
}

func verify(path string, ids []age.Identity, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec, err := age.Decrypt(bufio.NewReader(f), ids...)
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

func decryptReader(src io.Reader, ids []age.Identity) (io.Reader, error) {
	dec, err := age.Decrypt(bufio.NewReader(src), ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, errWrongKey
		}
		return nil, err
	}
	return dec, nil
}

// openSealed decrypts src with ids and extracts it into destDir, refusing to
// overwrite existing files. Extraction happens in a temp dir first so a wrong
// key or corrupted file leaves nothing behind.
func openSealed(src io.Reader, ids []age.Identity, destDir string, opts extractOptions) (string, error) {
	dec, err := decryptReader(src, ids)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(destDir, ".lockbox-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	top, err := extractArchive(dec, tmp, opts)
	if err != nil {
		return "", err
	}
	final := filepath.Join(destDir, top)
	if _, err := os.Lstat(final); err == nil {
		return "", withHint(fmt.Errorf("%s already exists", final), "move it out of the way, or extract somewhere else with -o <dir>")
	}
	if err := os.Rename(filepath.Join(tmp, top), final); err != nil {
		return "", err
	}
	return final, nil
}

// listVault decrypts src in memory and lists its archive entries without writing to disk.
func listVault(src io.Reader, ids []age.Identity) ([]archiveEntry, error) {
	dec, err := decryptReader(src, ids)
	if err != nil {
		return nil, err
	}
	return listArchive(dec)
}

// catVault decrypts src in memory and streams a single file to w.
func catVault(src io.Reader, ids []age.Identity, filePath string, w io.Writer) error {
	dec, err := decryptReader(src, ids)
	if err != nil {
		return err
	}
	return catArchive(dec, filePath, w)
}

// rekeyVault re-encrypts srcPath to outPath (which may be identical for in-place
// rotation) without ever writing plaintext to disk.
func rekeyVault(srcPath, outPath string, oldIDs []age.Identity, newRecipients []age.Recipient, verifyIDs []age.Identity, pb *progressBar) error {
	if len(newRecipients) == 0 {
		return errors.New("no new recipients specified")
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	dec, err := decryptReader(in, oldIDs)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), ".lockbox-rekey-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	h := sha256.New()
	enc, err := age.Encrypt(tmp, newRecipients...)
	if err != nil {
		tmp.Close()
		return err
	}
	var srcReader io.Reader = dec
	if pb != nil {
		srcReader = &progressReader{r: dec, pb: pb}
	}
	if _, err := io.Copy(io.MultiWriter(enc, h), srcReader); err != nil {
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
	in.Close()

	if len(verifyIDs) > 0 {
		if err := verify(tmp.Name(), verifyIDs, h.Sum(nil)); err != nil {
			return fmt.Errorf("rekey verification failed, original untouched: %w", err)
		}
	} else {
		if _, err := inspectHeader(tmp.Name()); err != nil {
			return fmt.Errorf("rekey header verification failed: %w", err)
		}
	}

	inPlace := filepath.Clean(srcPath) == filepath.Clean(outPath)
	if !inPlace {
		if _, err := os.Lstat(outPath); err == nil {
			return fmt.Errorf("%s already exists", outPath)
		}
	}
	return os.Rename(tmp.Name(), outPath)
}

// --- passphrases ---

// genPassphrase generates a Diceware passphrase of `words` words from the
// 2,048-word embedded wordlist (11 bits/word; 6 words = 66 bits of entropy).
func genPassphrase(words int) string {
	if words < 4 {
		words = 6
	}
	parts := make([]string, words)
	var b [2]byte
	for i := range words {
		rand.Read(b[:])
		idx := binary.BigEndian.Uint16(b[:]) & 0x07FF // exact uniform mod 2048
		parts[i] = dicewareWords[idx]
	}
	return strings.Join(parts, "-")
}

// genCodePassphrase generates a high-entropy base32 code passphrase (160 bits).
func genCodePassphrase() string {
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
	return readPassphrasePrompt("Passphrase: ", "Confirm:    ", confirm, "LOCKBOX_PASSPHRASE")
}

func readPassphrasePrompt(prompt, confirmPrompt string, confirm bool, envVar string) (string, error) {
	if envVar != "" {
		if p := os.Getenv(envVar); p != "" {
			return p, nil
		}
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", withHint(errors.New("no terminal to read a passphrase from"), "set "+envVar+" for non-interactive use")
	}
	fmt.Fprint(os.Stderr, pe.paint(sAccent, "› ")+prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if !confirm {
		return string(p), nil
	}
	if len(p) < 8 {
		return "", withHint(errors.New("passphrase must be at least 8 characters"), "or pass --gen to have lockbox generate a strong one")
	}
	fmt.Fprint(os.Stderr, pe.paint(sAccent, "› ")+confirmPrompt)
	p2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(p) != string(p2) {
		return "", errors.New("passphrases don't match; nothing was changed")
	}
	return string(p), nil
}

func passKeys(pass string) (age.Recipient, age.Identity, error) {
	pass, err := mixKeyfile(pass)
	if err != nil {
		return nil, nil, err
	}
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

// previewVault decrypts src in memory and returns its entries plus the leading
// bytes of each file, for browsing without writing plaintext to disk.
func previewVault(src io.Reader, ids []age.Identity) ([]archiveEntry, map[string][]byte, error) {
	dec, err := decryptReader(src, ids)
	if err != nil {
		return nil, nil, err
	}
	return previewArchive(dec, 256<<10, 64<<20)
}
