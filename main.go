// lockbox: encrypt folders into a single .lbx file, shred originals, and
// share them by link.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

const usage = `lockbox: encrypt, shred and share folders

  lockbox lock   <folder> [-o out.lbx] [--gen] [--shred] [--passes N] [-y]
  lockbox unlock <file.lbx> [-o dir] [--shred]
  lockbox shred  <path> [--passes N] [-y]
  lockbox share  <folder|file.lbx> [--via litterbox|local] [--expire 1h|12h|24h|72h]
                 [--addr :8787] [--downloads 1]
  lockbox fetch  <link> [-o dir]
  lockbox info   <file.lbx>

Passphrase is read from the terminal, or LOCKBOX_PASSPHRASE if set.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"lock": cmdLock, "unlock": cmdUnlock, "shred": cmdShred,
		"share": cmdShare, "fetch": cmdFetch, "info": cmdInfo,
	}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parse lets flags appear before or after the positional argument.
func parse(fs *flag.FlagSet, args []string, nPos int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) != nPos {
		return nil, fmt.Errorf("expected %d argument(s), got %d\n\n%s", nPos, len(pos), usage)
	}
	return pos, nil
}

func confirm(msg string) bool {
	fmt.Fprintf(os.Stderr, "%s Type 'yes' to continue: ", msg)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

func doShred(path string, passes int, yes bool) error {
	plan, err := planShred(path)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, shredNote)
	if !yes && !confirm(fmt.Sprintf("Permanently destroy %s (%d files, %s, %d passes)?",
		path, len(plan.files), humanBytes(plan.bytes), passes)) {
		return errors.New("aborted")
	}
	if err := plan.run(passes, os.Stderr); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "shredded %s\n", path)
	return nil
}

func cmdLock(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	out := fs.String("o", "", "output file (default <folder>.lbx)")
	gen := fs.Bool("gen", false, "generate a strong passphrase")
	shred := fs.Bool("shred", false, "shred the original after a verified lock")
	passes := fs.Int("passes", 3, "overwrite passes for --shred")
	yes := fs.Bool("y", false, "don't ask before shredding")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := filepath.Clean(pos[0])
	if _, err := os.Lstat(src); err != nil {
		return err
	}
	if *out == "" {
		*out = src + ext
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists", *out)
	}

	var pass string
	if *gen {
		pass = genPassphrase()
		fmt.Fprintf(os.Stderr, "Passphrase (write it down, it is not stored anywhere):\n\n    %s\n\n", pass)
	} else if pass, err = readPassphrase(true); err != nil {
		return err
	}
	r, id, err := passKeys(pass)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "encrypting and verifying...")
	if err := sealTo(src, *out, r, id); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "locked -> %s\n", *out)
	if *shred {
		return doShred(src, *passes, *yes)
	}
	fmt.Fprintf(os.Stderr, "original still at %s (run `lockbox shred %s` to destroy it)\n", src, src)
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	out := fs.String("o", "", "directory to unlock into (default: next to the .lbx)")
	shred := fs.Bool("shred", false, "shred the .lbx after unlocking")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := pos[0]
	if *out == "" {
		*out = filepath.Dir(src)
	}
	pass, err := readPassphrase(false)
	if err != nil {
		return err
	}
	_, id, err := passKeys(pass)
	if err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	final, err := openSealed(f, id, *out)
	f.Close()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "unlocked -> %s\n", final)
	if *shred {
		return doShred(src, 1, true)
	}
	return nil
}

func cmdShred(args []string) error {
	fs := flag.NewFlagSet("shred", flag.ContinueOnError)
	passes := fs.Int("passes", 3, "overwrite passes")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *passes < 1 {
		return errors.New("--passes must be at least 1")
	}
	return doShred(pos[0], *passes, *yes)
}

func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	via := fs.String("via", "litterbox", "litterbox (temporary public host) or local (serve from this machine)")
	expire := fs.String("expire", "24h", "litterbox expiry: 1h, 12h, 24h, 72h")
	addr := fs.String("addr", ":8787", "listen address for --via local")
	downloads := fs.Int("downloads", 1, "for --via local: stop after N downloads (0 = until Ctrl-C)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := filepath.Clean(pos[0])

	// An existing .lbx is shared as-is: the recipient needs its passphrase.
	// Anything else is sealed with a fresh one-time key that rides in the link.
	blob := src
	var key *age.X25519Identity
	if kind, err := headerKind(src); err != nil || kind == "unknown" {
		key, err = age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "lockbox-share-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		blob = filepath.Join(dir, "share"+ext)
		fmt.Fprintln(os.Stderr, "encrypting...")
		if err := sealTo(src, blob, key.Recipient(), key); err != nil {
			return err
		}
	}

	printLink := func(l string) {
		fmt.Println(buildShareLink(l, key))
	}
	switch *via {
	case "litterbox":
		fmt.Fprintf(os.Stderr, "uploading encrypted file to litterbox.catbox.moe (expires in %s)...\n", *expire)
		link, err := uploadLitterbox(blob, *expire)
		if err != nil {
			return err
		}
		printLink(link)
	case "local":
		return serveLocal(blob, *addr, *downloads, func(urls []string) {
			fmt.Fprintln(os.Stderr, "serving on your network; anyone with the link can fetch it. Ctrl-C to stop.")
			for _, u := range urls {
				printLink(u)
			}
		})
	default:
		return fmt.Errorf("unknown --via %q", *via)
	}
	if key != nil {
		fmt.Fprintln(os.Stderr, "the key is in the link after '#'; it never reaches the server. Recipient runs: lockbox fetch '<link>'")
	} else {
		fmt.Fprintln(os.Stderr, "recipient runs: lockbox fetch '<link>' and enters the passphrase")
	}
	return nil
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	out := fs.String("o", ".", "directory to unlock into")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	f, key, err := fetchLink(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	var id age.Identity
	if key != "" {
		if id, err = age.ParseX25519Identity(key); err != nil {
			return fmt.Errorf("bad key in link: %w", err)
		}
	} else {
		pass, err := readPassphrase(false)
		if err != nil {
			return err
		}
		if _, id, err = passKeys(pass); err != nil {
			return err
		}
	}
	final, err := openSealed(f, id, *out)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "fetched -> %s\n", final)
	return nil
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	kind, err := headerKind(pos[0])
	if err != nil {
		return err
	}
	st, err := os.Stat(pos[0])
	if err != nil {
		return err
	}
	fmt.Printf("file:      %s\nsize:      %s\nlocked by: %s\n", pos[0], humanBytes(st.Size()), kind)
	return nil
}

func humanBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	d, e := int64(u), 0
	for m := n / u; m >= u; m /= u {
		d *= u
		e++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(d), "KMGTPE"[e])
}
