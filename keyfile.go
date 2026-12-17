package main

// Keyfile second factor: a random file (typically on a USB stick) that must be
// present, together with the passphrase, to open a vault or the stash's secret
// volume. The file's hash is mixed into the passphrase before scrypt, so
// neither factor alone opens anything. Anyone who copies the file gets the
// factor; this is "something you have" without anti-cloning protection (that
// needs real hardware, see hardware/pico).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const keyfileMin = 32

// keyfilePath is set by the global --keyfile flag or $LOCKBOX_KEYFILE.
var keyfilePath string

// extractKeyfileFlag removes a global --keyfile <path> from args.
func extractKeyfileFlag(args []string) ([]string, error) {
	keyfilePath = os.Getenv("LOCKBOX_KEYFILE")
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--keyfile" || a == "-keyfile":
			if i+1 >= len(args) {
				return nil, errors.New("--keyfile needs a path")
			}
			keyfilePath = args[i+1]
			i++
		case strings.HasPrefix(a, "--keyfile="):
			keyfilePath = strings.TrimPrefix(a, "--keyfile=")
		default:
			out = append(out, a)
		}
	}
	return out, nil
}

// keyfileSecret returns the hex digest of the keyfile ("" if none in use).
func keyfileSecret() (string, error) {
	if keyfilePath == "" {
		return "", nil
	}
	f, err := os.Open(keyfilePath)
	if err != nil {
		return "", withHint(fmt.Errorf("can't read keyfile: %w", err), "is the USB stick plugged in? create one with: lockbox keyfile create <drive>")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", err
	}
	if len(b) < keyfileMin {
		return "", fmt.Errorf("keyfile %s is too small (need at least %d bytes)", keyfilePath, keyfileMin)
	}
	h := sha256.Sum256(append([]byte("lockbox-keyfile-v1\x00"), b...))
	return hex.EncodeToString(h[:]), nil
}

// mixKeyfile folds the keyfile into a passphrase. No keyfile: unchanged.
func mixKeyfile(pass string) (string, error) {
	s, err := keyfileSecret()
	if err != nil || s == "" {
		return pass, err
	}
	return pass + "\x00" + s, nil
}

func cmdKeyfile(args []string) error {
	if len(args) == 0 || args[0] != "create" {
		_, err := parse(newFlags("keyfile"), []string{"-h"}, 0)
		return err
	}
	fs := newFlags("keyfile")
	name := fs.String("name", "lockbox.key", "file `name` when the target is a folder or drive")
	size := fs.Int("bytes", 64, "key size in `bytes` (min 32)")
	pos, err := parse(fs, args[1:], 1)
	if err != nil {
		return err
	}
	if *size < keyfileMin {
		return fmt.Errorf("--bytes must be at least %d", keyfileMin)
	}
	target := pos[0]
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		target = filepath.Join(target, filepath.Base(*name))
	} else if err != nil {
		if root, derr := resolveDrive(target); derr == nil {
			target = filepath.Join(root, filepath.Base(*name))
		}
	}
	b := make([]byte, *size)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	okf("keyfile written: %s", em(target))
	hintf("use it with: lockbox <lock|unlock|stash ...> --keyfile %s", target)
	hintf("with a stash, only the SECRET volume uses the keyfile; the decoy opens with its passphrase alone")
	warnf("back it up: lose the file and anything locked with it is gone. Anyone who copies it holds that factor")
	return nil
}
