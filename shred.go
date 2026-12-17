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
			// If a subdirectory is unreadable (e.g. chmod 000/100), make it
			// accessible so we can still plan and destroy it cleanly.
			if os.IsPermission(err) && d != nil && d.IsDir() {
				if chmodErr := os.Chmod(path, 0o700); chmodErr == nil {
					p.dirs = append(p.dirs, path)
					return nil
				}
			}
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

// refuseDangerous blocks obvious foot-guns: /, $HOME, drive roots, and mount points
// (shred the contents of a drive, not the drive's root).
func refuseDangerous(abs string) error {
	home, _ := os.UserHomeDir()
	clean := filepath.Clean(abs)
	if clean == "/" || (home != "" && clean == filepath.Clean(home)) || clean == filepath.Dir(clean) {
		return fmt.Errorf("refusing to shred %s: that's a root or home folder", abs)
	}
	if isMountPoint(clean) {
		return fmt.Errorf("refusing to shred %s: it is a mount point", abs)
	}
	return nil
}

// run destroys everything in the plan. pb (may be nil) counts bytes overwritten
// across all passes, so its total should be p.bytes*passes.
func (p *shredPlan) run(passes int, pb *progressBar) error {
	// Ensure all directories are writable/traversable (shallowest first) so
	// read-only subdirectories don't block file overwrites or renames.
	shallow := append([]string(nil), p.dirs...)
	sort.Slice(shallow, func(i, j int) bool {
		return strings.Count(shallow[i], string(filepath.Separator)) < strings.Count(shallow[j], string(filepath.Separator))
	})
	for _, d := range shallow {
		if info, err := os.Lstat(d); err == nil && info.Mode().Perm()&0o700 != 0o700 {
			_ = os.Chmod(d, info.Mode().Perm()|0o700)
		}
	}

	for _, f := range p.files {
		if err := shredFile(f, passes, pb); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	// Deepest directories first.
	deep := append([]string(nil), p.dirs...)
	sort.Slice(deep, func(i, j int) bool {
		return strings.Count(deep[i], string(filepath.Separator)) > strings.Count(deep[j], string(filepath.Separator))
	})
	for _, d := range deep {
		if err := scrubName(d); err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
	}
	return nil
}

// shredFile overwrites a regular file's contents `passes` times with random
// data (fsync after each), truncates it, renames it, then unlinks it.
// Symlinks are removed without touching their target.
func shredFile(path string, passes int, pb *progressBar) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.Remove(path)
	}
	if hasMultipleHardLinks(info) {
		fmt.Fprintf(notices, "warning: %s has other hard links; their data is overwritten too\n", path)
	}
	if info.Mode().Perm()&0o200 == 0 {
		_ = os.Chmod(path, info.Mode().Perm()|0o200)
	}
	if err := overwrite(path, info.Size(), passes, pb); err != nil {
		return err
	}
	return scrubName(path)
}

func overwrite(path string, size int64, passes int, pb *progressBar) error {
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
			pb.Add(int64(n))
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
