package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const shredNote = "note: on SSDs, USB flash and APFS, overwriting can't guarantee old copies of blocks are gone.\n" +
	"      Data that was only ever stored inside a .lbx is safe either way; that's the reliable protection."

type shredPlan struct {
	files []string // regular files and symlinks
	dirs  []string
	bytes int64
}

func planShred(root string) (*shredPlan, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := refuseDangerous(abs); err != nil {
		return nil, err
	}
	p := &shredPlan{}
	err = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			p.dirs = append(p.dirs, path)
			return nil
		}
		p.files = append(p.files, path)
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				p.bytes += info.Size()
			}
		}
		return nil
	})
	return p, err
}

// refuseDangerous blocks obvious foot-guns: /, $HOME, and mount points
// (shred the contents of a drive, not the drive's root).
func refuseDangerous(abs string) error {
	home, _ := os.UserHomeDir()
	if abs == "/" || abs == home || abs == filepath.Dir(abs) {
		return fmt.Errorf("refusing to shred %s", abs)
	}
	var st, pst syscall.Stat_t
	if syscall.Lstat(abs, &st) == nil && syscall.Stat(filepath.Dir(abs), &pst) == nil {
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Dev != pst.Dev {
			return fmt.Errorf("refusing to shred %s: it is a mount point", abs)
		}
	}
	return nil
}

func (p *shredPlan) run(passes int, log io.Writer) error {
	for i, f := range p.files {
		fmt.Fprintf(log, "\r[%d/%d] shredding", i+1, len(p.files))
		if err := shredFile(f, passes); err != nil {
			fmt.Fprintln(log)
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	if len(p.files) > 0 {
		fmt.Fprintln(log)
	}
	// Deepest directories first.
	sort.Slice(p.dirs, func(i, j int) bool {
		return strings.Count(p.dirs[i], string(filepath.Separator)) > strings.Count(p.dirs[j], string(filepath.Separator))
	})
	for _, d := range p.dirs {
		if err := scrubName(d); err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
	}
	return nil
}

// shredFile overwrites a regular file's contents `passes` times with random
// data (fsync after each), truncates it, renames it, then unlinks it.
// Symlinks are removed without touching their target.
func shredFile(path string, passes int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.Remove(path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		fmt.Fprintf(os.Stderr, "\nwarning: %s has other hard links; their data is overwritten too\n", path)
	}
	if info.Mode().Perm()&0o200 == 0 {
		os.Chmod(path, info.Mode().Perm()|0o200)
	}
	if err := overwrite(path, info.Size(), passes); err != nil {
		return err
	}
	return scrubName(path)
}

func overwrite(path string, size int64, passes int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	var seed [32]byte
	rand.Read(seed[:])
	rng := mrand.NewChaCha8(seed)
	buf := make([]byte, 1<<20)

	for range passes {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		for left := size; left > 0; {
			n := int(min(left, int64(len(buf))))
			rng.Read(buf[:n])
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			left -= int64(n)
		}
		if err := f.Sync(); err != nil { // F_FULLFSYNC on macOS
			return err
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	return f.Sync()
}

// scrubName renames an entry to random names (to overwrite the directory
// entry's name) and then removes it.
func scrubName(path string) error {
	cur := path
	for range 3 {
		b := make([]byte, 8)
		rand.Read(b)
		next := filepath.Join(filepath.Dir(path), hex.EncodeToString(b))
		if err := os.Rename(cur, next); err != nil {
			break
		}
		cur = next
	}
	return os.Remove(cur)
}
