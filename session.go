package main

// Edit sessions: unlock a vault into a private temporary folder, let the user
// work on the files, then re-lock any changes and shred the temporary copy.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/term"
)

type editSession struct {
	vault    string
	recips   []age.Recipient
	verify   []age.Identity
	dir      string // private temp dir holding the plaintext
	root     string // the unlocked file or folder inside dir
	inMemory bool
	before   string // fingerprint of the plaintext when opened
	vaultMod time.Time
	vaultLen int64
}

// sessionBase prefers a RAM-backed tmpfs so plaintext never reaches a disk.
func sessionBase() (string, bool) {
	if runtime.GOOS == "linux" {
		if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
			if f, err := os.CreateTemp("/dev/shm", ".lockbox-probe-*"); err == nil {
				f.Close()
				os.Remove(f.Name())
				return "/dev/shm", true
			}
		}
	}
	return os.TempDir(), false
}

func startSession(vault string, ids []age.Identity, recips []age.Recipient, verify []age.Identity, pb *progressBar) (*editSession, error) {
	st, err := os.Stat(vault)
	if err != nil {
		return nil, err
	}
	base, mem := sessionBase()
	dir, err := os.MkdirTemp(base, "lockbox-open-*")
	if err != nil {
		return nil, err
	}
	s := &editSession{vault: vault, recips: recips, verify: verify, dir: dir, inMemory: mem, vaultMod: st.ModTime(), vaultLen: st.Size()}
	f, err := os.Open(vault)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	defer f.Close()
	s.root, err = openSealed(&progressReader{r: f, pb: pb}, ids, dir, extractOptions{})
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if s.before, err = fingerprint(s.root); err != nil {
		s.wipe()
		return nil, err
	}
	return s, nil
}

// fingerprint hashes names, types, permissions, contents and link targets.
func fingerprint(root string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%v\x00", filepath.ToSlash(rel), info.Mode())
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			fmt.Fprintf(h, "%s\x00", t)
		case info.Mode().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				return err
			}
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

func (s *editSession) changed() (bool, string, error) {
	now, err := fingerprint(s.root)
	return now != s.before, now, err
}

// save re-locks the plaintext if it changed, then shreds the session. If the
// vault was modified elsewhere meanwhile, the edit goes to a new file instead.
// On error nothing is shredded, so no work is lost.
func (s *editSession) save(pb *progressBar) (out string, changed bool, err error) {
	changed, snap, err := s.changed()
	if err != nil {
		return "", false, err
	}
	if !changed {
		return s.vault, false, s.wipe()
	}
	out = s.vault
	if st, err := os.Stat(s.vault); err != nil || !st.ModTime().Equal(s.vaultMod) || st.Size() != s.vaultLen {
		out = uniquePath(strings.TrimSuffix(s.vault, filepath.Ext(s.vault)) + "-edited" + ext)
	}
	b := make([]byte, 6)
	rand.Read(b)
	tmp := filepath.Join(filepath.Dir(out), ".lockbox-save-"+hex.EncodeToString(b)+ext)
	opts := archiveOptions{Progress: pb}
	pb.Reset("re-locking", measureTree(s.root, opts))
	if err := sealTo(s.root, tmp, s.recips, s.verify, opts); err != nil {
		return "", true, err
	}
	// If anything touched the files while they were being sealed (an app
	// still saving, or the guard shredding them), what was sealed may be a
	// mix; don't let it replace the vault.
	if after, err := fingerprint(s.root); err != nil || after != snap {
		os.Remove(tmp)
		return "", true, errors.New("the files changed while being re-locked; nothing was replaced, try again")
	}
	if st, err := os.Stat(s.vault); err == nil {
		_ = os.Chmod(tmp, st.Mode().Perm())
	}
	if err := os.Rename(tmp, out); err != nil {
		os.Remove(tmp)
		return "", true, err
	}
	return out, true, s.wipe()
}

// wipe shreds the session's plaintext (one pass: it was temporary).
func (s *editSession) wipe() error {
	plan, err := planShred(s.dir)
	if err != nil {
		return os.RemoveAll(s.dir)
	}
	if err := plan.run(1, nil); err != nil {
		return os.RemoveAll(s.dir)
	}
	return nil
}

func (s *editSession) where() string {
	if s.inMemory {
		return "in memory (" + filepath.Dir(s.dir) + ")"
	}
	return "on disk in a private temp folder"
}

// openInFileManager shows path in Finder / Explorer / the desktop's file manager.
func openInFileManager(path string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", path)
	case "windows":
		cmd = exec.Command("explorer", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	return cmd.Start()
}

func cmdOpen(args []string) error {
	fs := newFlags("open")
	shell := fs.Bool("shell", false, "start a shell in the unlocked folder; exiting it re-locks")
	reveal := fs.Bool("reveal", false, "show the unlocked folder in your file manager")
	var idFiles, recArgs, recFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	fs.Var(&recArgs, "r", "re-lock to this recipient `key` (needed for vaults shared with several keys); repeatable")
	fs.Var(&recFiles, "R", "re-lock to every key in `file`; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return withHint(fmt.Errorf("open is interactive and needs a terminal"), "for scripts, use unlock / add / rm")
	}
	vault := pos[0]
	c, err := vaultCredentials(vault, idFiles, "Passphrase: ")
	if err != nil {
		return err
	}
	recips, verify, err := relockKeys(c, recArgs, recFiles)
	if err != nil {
		return err
	}
	pb := newProgress("unlocking", fileSize(vault))
	s, err := startSession(vault, c.ids, recips, verify, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	okf("opened %s %s %s", em(vault), pe.paint(sDim, glyph.arrow), em(s.root))
	hintf("plaintext is %s until you finish", s.where())

	// Ctrl-C and termination re-lock instead of leaving plaintext behind.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	discard := false
	if *shell {
		sh := os.Getenv("SHELL")
		if runtime.GOOS == "windows" {
			sh = os.Getenv("COMSPEC")
		}
		if sh == "" {
			sh = "/bin/sh"
		}
		dir := s.root
		if st, err := os.Stat(dir); err == nil && !st.IsDir() {
			dir = filepath.Dir(dir)
		}
		stepf("starting %s in the unlocked folder; %s", sh, pe.paint(sDim, "exit the shell to re-lock"))
		cmd := exec.Command(sh)
		cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, os.Stdin, os.Stdout, os.Stderr
		cmd.Env = append(os.Environ(), "LOCKBOX_SESSION="+vault)
		_ = cmd.Run()
	} else {
		if *reveal {
			if err := openInFileManager(s.root); err != nil {
				warnf("couldn't open a file manager: %v", err)
			}
		}
		fmt.Fprintf(os.Stderr, "%s edit the files, then press %s to re-lock %s ",
			pe.paint(sAccent, glyph.step), em("Enter"), pe.paint(sDim, "(type discard to throw changes away)"))
		line := make(chan string, 1)
		go func() {
			l, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			line <- strings.TrimSpace(l)
		}()
		select {
		case l := <-line:
			discard = strings.EqualFold(l, "discard")
		case <-sig:
			fmt.Fprintln(os.Stderr)
			stepf("interrupted; re-locking so nothing is left behind")
		}
	}

	if discard {
		if err := s.wipe(); err != nil {
			return err
		}
		okf("discarded changes; %s is unchanged and the temp copy is shredded", em(vault))
		return nil
	}
	pb = newProgress("re-locking", 0)
	out, changed, err := s.save(pb)
	pb.Finish()
	if err != nil {
		hintf("your edits are still at %s", s.root)
		return err
	}
	switch {
	case !changed:
		okf("no changes; temp copy shredded %s", pe.paint(sDim, glyph.gone))
	case out != vault:
		warnf("%s changed while you were editing, so your version was saved separately", vault)
		okf("saved %s %s", em(out), pe.paint(sDim, "· verified · temp copy shredded"))
	default:
		okf("re-locked %s %s", em(out), pe.paint(sDim, "· verified · temp copy shredded "+glyph.gone))
	}
	return nil
}
