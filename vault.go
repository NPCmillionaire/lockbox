package main

// Changing a vault in place: add, remove, verify. Everything streams through
// memory; plaintext never touches disk.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
)

// relockKeys works out how to re-lock a vault after changing it: new -r/-R
// recipients if given, else the same passphrase, else the public half of the
// single private key that opened it. Vaults shared with several keys need -r,
// because their other recipients can't be recovered from the file.
func relockKeys(c *creds, recArgs, recFiles []string) ([]age.Recipient, []age.Identity, error) {
	if len(recArgs) > 0 || len(recFiles) > 0 {
		r, err := collectRecipients(recArgs, recFiles)
		return r, nil, err
	}
	if c.pass != "" {
		r, id, err := passKeys(c.pass)
		if err != nil {
			return nil, nil, err
		}
		return []age.Recipient{r}, []age.Identity{id}, nil
	}
	if c.vh != nil && len(c.vh.Recipients) > 1 {
		return nil, nil, withHint(fmt.Errorf("this vault is locked to %d keys; lockbox can't tell who the others are", len(c.vh.Recipients)),
			"pass every recipient with -r (or -R file) so nobody loses access")
	}
	for _, id := range c.ids {
		var r age.Recipient
		switch v := id.(type) {
		case *age.X25519Identity:
			r = v.Recipient()
		case *age.HybridIdentity:
			r = v.Recipient()
		case *agessh.Ed25519Identity:
			r = v.Recipient()
		case *agessh.RSAIdentity:
			r = v.Recipient()
		case *agessh.EncryptedSSHIdentity:
			r = v.Recipient()
		}
		if r != nil {
			return []age.Recipient{r}, []age.Identity{id}, nil
		}
	}
	return nil, nil, withHint(errors.New("can't work out which key to re-lock to"), "pass the recipient with -r")
}

// rewriteVault streams vault's archive through edit, re-encrypts the result
// to recipients, verifies it and atomically replaces the vault.
func rewriteVault(vault string, ids []age.Identity, recipients []age.Recipient, verifyIDs []age.Identity, edit func(tr *tar.Reader, tw *tar.Writer) error) error {
	in, err := os.Open(vault)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	dec, err := decryptReader(in, ids)
	if err != nil {
		return err
	}
	gzr, err := gzip.NewReader(dec)
	if err != nil {
		return fmt.Errorf("not a lockbox archive: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(vault), ".lockbox-edit-*.tmp")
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
	gzw := newGzipWriter(io.MultiWriter(enc, h))
	tw := tar.NewWriter(gzw)
	if err := edit(tar.NewReader(gzr), tw); err != nil {
		tmp.Close()
		return err
	}
	for _, c := range []io.Closer{tw, gzw, enc} {
		if err := c.Close(); err != nil {
			tmp.Close()
			return err
		}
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
			return fmt.Errorf("verification failed, vault untouched: %w", err)
		}
	} else if _, err := inspectHeader(tmp.Name()); err != nil {
		return fmt.Errorf("header check failed, vault untouched: %w", err)
	}
	_ = os.Chmod(tmp.Name(), st.Mode().Perm())
	return os.Rename(tmp.Name(), vault)
}

func copyEntry(tw *tar.Writer, hdr *tar.Header, r io.Reader) error {
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if hdr.Typeflag == tar.TypeReg {
		_, err := io.Copy(tw, r)
		return err
	}
	return nil
}

// cleanVaultPath turns a user-typed in-vault path into a safe relative slash path.
func cleanVaultPath(p string) (string, error) {
	p = strings.Trim(path.Clean("/"+filepath.ToSlash(p)), "/")
	if p == "" || p == "." {
		return "", nil
	}
	if !filepath.IsLocal(filepath.FromSlash(p)) {
		return "", fmt.Errorf("%q isn't a path inside the vault", p)
	}
	return p, nil
}

// addToVault copies srcs into the vault under dir (relative to its top
// folder). Existing entries with the same names are replaced.
func addToVault(vault string, c *creds, recipients []age.Recipient, verifyIDs []age.Identity, srcs []string, dir string, pb *progressBar) (added int, err error) {
	dir, err = cleanVaultPath(dir)
	if err != nil {
		return 0, err
	}
	for _, s := range srcs {
		if _, err := os.Lstat(s); err != nil {
			return 0, err
		}
	}
	err = rewriteVault(vault, c.ids, recipients, verifyIDs, func(tr *tar.Reader, tw *tar.Writer) error {
		hdr, err := tr.Next()
		if err != nil {
			return fmt.Errorf("reading vault: %w", err)
		}
		top := strings.SplitN(strings.TrimSuffix(hdr.Name, "/"), "/", 2)[0]
		if hdr.Typeflag != tar.TypeDir {
			return errors.New("this vault holds a single file, so there's no folder to add to; lock a folder instead")
		}
		// Names that the new files will occupy.
		replace := map[string]bool{}
		prefixes := make([]string, len(srcs))
		for i, s := range srcs {
			prefixes[i] = path.Join(top, dir, filepath.Base(filepath.Clean(s)))
			pfx := prefixes[i]
			_ = walkSource(s, archiveOptions{}, func(_ string, rel string, info os.FileInfo) error {
				name := pfx
				if rel != "." {
					name = path.Join(pfx, rel)
				}
				replace[name] = true
				return nil
			})
		}
		seen := map[string]bool{}
		first := true
		for {
			if !first {
				hdr, err = tr.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					return err
				}
			}
			first = false
			if replace[strings.TrimSuffix(hdr.Name, "/")] {
				continue
			}
			seen[strings.TrimSuffix(hdr.Name, "/")] = true
			if err := copyEntry(tw, hdr, tr); err != nil {
				return err
			}
		}
		// Make sure parent folders exist for the new entries.
		if dir != "" {
			parts := strings.Split(dir, "/")
			for i := range parts {
				name := path.Join(append([]string{top}, parts[:i+1]...)...)
				if seen[name] {
					continue
				}
				if err := tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Now()}); err != nil {
					return err
				}
			}
		}
		for i, s := range srcs {
			opts := archiveOptions{Progress: pb}
			if err := appendTree(tw, filepath.Clean(s), prefixes[i], opts); err != nil {
				return err
			}
		}
		added = len(replace)
		return nil
	})
	return added, err
}

// removeFromVault drops the given in-vault paths (and everything under them).
func removeFromVault(vault string, c *creds, recipients []age.Recipient, verifyIDs []age.Identity, paths []string) (removed int, err error) {
	var want []string
	for _, p := range paths {
		cp, err := cleanVaultPath(p)
		if err != nil {
			return 0, err
		}
		if cp == "" {
			return 0, errors.New("refusing to remove everything; delete the vault instead")
		}
		want = append(want, cp)
	}
	err = rewriteVault(vault, c.ids, recipients, verifyIDs, func(tr *tar.Reader, tw *tar.Writer) error {
		top := ""
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			name := strings.TrimSuffix(hdr.Name, "/")
			if top == "" {
				top = strings.SplitN(name, "/", 2)[0]
			}
			if name != top && normalizeEntryMatch(name, top, want) {
				removed++
				continue
			}
			if err := copyEntry(tw, hdr, tr); err != nil {
				return err
			}
		}
		if removed == 0 {
			return fmt.Errorf("nothing in the vault matches %s", strings.Join(paths, ", "))
		}
		return nil
	})
	return removed, err
}

// verifyVault decrypts and reads the whole vault, checking every
// authentication tag and the gzip checksum, without writing anything.
func verifyVault(r io.Reader, ids []age.Identity) (entries int, bytes int64, err error) {
	dec, err := decryptReader(bufio.NewReader(r), ids)
	if err != nil {
		return 0, 0, err
	}
	gz, err := gzip.NewReader(dec)
	if err != nil {
		return 0, 0, fmt.Errorf("not a lockbox archive: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return entries, bytes, err
		}
		entries++
		n, err := io.Copy(io.Discard, tr)
		if err != nil {
			return entries, bytes, err
		}
		if hdr.Typeflag == tar.TypeReg && n != hdr.Size {
			return entries, bytes, fmt.Errorf("%s is truncated", cleanText(hdr.Name))
		}
		bytes += n
	}
	if _, err := io.Copy(io.Discard, gz); err != nil { // gzip checksum
		return entries, bytes, err
	}
	if _, err := io.Copy(io.Discard, dec); err != nil { // final age chunk
		return entries, bytes, err
	}
	return entries, bytes, nil
}

// ---- commands ----

func cmdAdd(args []string) error {
	fs := newFlags("add")
	to := fs.String("to", "", "put the files in this `folder` inside the vault")
	var idFiles, recArgs, recFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	fs.Var(&recArgs, "r", "re-lock to this recipient `key` (needed for vaults shared with several keys); repeatable")
	fs.Var(&recFiles, "R", "re-lock to every key in `file`; repeatable")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return &usageError{"add", "add needs <file.lbx> and at least one <path> to add"}
	}
	vault, srcs := pos[0], pos[1:]
	for _, s := range srcs {
		if _, err := os.Lstat(s); err != nil {
			return err
		}
	}
	c, err := vaultCredentials(vault, idFiles, "Passphrase: ")
	if err != nil {
		return err
	}
	recips, verifyIDs, err := relockKeys(c, recArgs, recFiles)
	if err != nil {
		return err
	}
	var total int64
	for _, s := range srcs {
		total += measureTree(s, archiveOptions{})
	}
	pb := newProgress("adding", total)
	n, err := addToVault(vault, c, recips, verifyIDs, srcs, *to, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	okf("added %d entr%s to %s %s", n, map[bool]string{true: "y", false: "ies"}[n == 1], em(vault), pe.paint(sDim, "· re-locked and verified in memory"))
	hintf("the originals are still on disk; shred them with: lockbox shred %s", strings.Join(srcs, " "))
	return nil
}

func cmdRm(args []string) error {
	fs := newFlags("rm")
	var idFiles, recArgs, recFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	fs.Var(&recArgs, "r", "re-lock to this recipient `key` (needed for vaults shared with several keys); repeatable")
	fs.Var(&recFiles, "R", "re-lock to every key in `file`; repeatable")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return &usageError{"rm", "rm needs <file.lbx> and at least one <path> inside it"}
	}
	vault, paths := pos[0], pos[1:]
	c, err := vaultCredentials(vault, idFiles, "Passphrase: ")
	if err != nil {
		return err
	}
	recips, verifyIDs, err := relockKeys(c, recArgs, recFiles)
	if err != nil {
		return err
	}
	n, err := removeFromVault(vault, c, recips, verifyIDs, paths)
	if err != nil {
		return err
	}
	okf("removed %d entr%s from %s %s", n, map[bool]string{true: "y", false: "ies"}[n == 1], em(vault), pe.paint(sDim, "· re-locked and verified"))
	return nil
}

func cmdVerify(args []string) error {
	fs := newFlags("verify")
	var idFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return &usageError{"verify", "verify needs at least one <file.lbx>"}
	}
	failed := 0
	var lastPass string
	for _, v := range pos {
		vh, err := inspectHeader(v)
		var c *creds
		switch {
		case err != nil:
			if _, serr := os.Stat(v); serr != nil {
				err = serr
			} else {
				err = fmt.Errorf("%s is not a lockbox vault", v)
			}
		case vh.hasScrypt() && lastPass != "" && len(idFiles) == 0:
			// Try the passphrase that worked for the previous vault first.
			_, id, _ := passKeys(lastPass)
			c = &creds{ids: []age.Identity{id}, pass: lastPass, vh: vh}
			if f, ferr := os.Open(v); ferr == nil {
				_, derr := decryptReader(f, c.ids)
				f.Close()
				if derr != nil {
					c, err = unlockCreds(idFiles, vh, "Passphrase for "+v+": ")
				}
			}
		default:
			c, err = unlockCreds(idFiles, vh, "Passphrase for "+v+": ")
		}
		if err == nil {
			lastPass = c.pass
			var f *os.File
			if f, err = os.Open(v); err == nil {
				pb := newProgress("verifying "+filepath.Base(v), fileSize(v))
				var entries int
				var n int64
				entries, n, err = verifyVault(&progressReader{r: f, pb: pb}, c.ids)
				pb.Finish()
				f.Close()
				if err == nil {
					okf("%s %s", em(v), pe.paint(sDim, fmt.Sprintf("· intact · %d entries · %s", entries, humanBytes(n))))
					continue
				}
			}
		}
		failed++
		msg, hint := friendlyError(err)
		fmt.Fprintf(os.Stderr, "%s %s: %s\n", pe.paint(sBad, glyph.fail), v, msg)
		if hint != "" {
			hintf("%s", hint)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d vault%s failed verification", failed, len(pos), plural(len(pos)))
	}
	return nil
}
