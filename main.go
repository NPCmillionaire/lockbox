// lockbox: encrypt folders into a single .lbx file, shred originals, and
// share them by link.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

var (
	version = "2.0.0"
	commit  = "dev"
)

const usage = `lockbox: encrypt, shred and share folders

  lockbox lock    <path> [-o out.lbx] [--gen] [--gen-words N] [--gen-code]
                  [-r recipient ...] [-R recipients.txt]
                  [--exclude glob ...] [--gitignore] [--shred] [--passes N] [-y]
  lockbox unlock  <file.lbx> [-o dir] [-i key ...] [--file path ...]
                  [--max-size MB] [--shred]
  lockbox ls      <file.lbx> [-i key ...]
  lockbox cat     <file.lbx> <path> [-i key ...]
  lockbox rekey   <file.lbx> [-i oldkey ...] [-r newrecipient ...] [-R file]
                  [--gen] [--gen-words N] [-o out.lbx]
  lockbox keygen  [-o key.txt] [--pq] [-f]
  lockbox shred   <path> [--passes N] [-y]
  lockbox share   <path|file.lbx> [--via litterbox|local|html|url|tailscale|tor]
                  [--expire 1h|12h|24h|72h] [--addr :8787] [--downloads 1]
                  [--qr] [--no-web] [-o drop.html] [--put-url URL] [--get-url URL]
                  [--exclude glob ...] [--gitignore]
  lockbox fetch   <link> [-o dir] [-i key ...] [--file path ...] [--max-size MB]
  lockbox info    <file.lbx>
  lockbox version

Recipients (-r) accept age1..., age1pq1... (post-quantum), ssh-ed25519/ssh-rsa,
github:<username>, or a public key file.
Identities (-i) accept age key files, SSH private keys, or LOCKBOX_IDENTITY.
Passphrase is read from the terminal, or LOCKBOX_PASSPHRASE if set.
`

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"lock":    cmdLock,
		"unlock":  cmdUnlock,
		"ls":      cmdLS,
		"cat":     cmdCat,
		"rekey":   cmdRekey,
		"keygen":  cmdKeygen,
		"shred":   cmdShred,
		"share":   cmdShare,
		"fetch":   cmdFetch,
		"info":    cmdInfo,
		"version": cmdVersion,
		"-v":      cmdVersion,
		"--version": cmdVersion,
		"help":    func([]string) error { fmt.Print(usage); return nil },
		"-h":      func([]string) error { fmt.Print(usage); return nil },
		"--help":  func([]string) error { fmt.Print(usage); return nil },
	}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parse lets flags appear before or after positional arguments.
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
	if nPos >= 0 && len(pos) != nPos {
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

func collectRecipients(recArgs, recFiles []string) ([]age.Recipient, error) {
	var recs []age.Recipient
	for _, a := range recArgs {
		r, err := parseRecipientArg(a)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r...)
	}
	for _, f := range recFiles {
		r, err := parseRecipientsFile(f)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r...)
	}
	return recs, nil
}

func resolveUnlockIdentities(idFiles []string) ([]age.Identity, error) {
	ids, err := loadIdentities(idFiles)
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		return ids, nil
	}
	pass, err := readPassphrase(false)
	if err != nil {
		return nil, err
	}
	_, id, err := passKeys(pass)
	if err != nil {
		return nil, err
	}
	return []age.Identity{id}, nil
}

func cmdVersion(_ []string) error {
	fmt.Printf("lockbox %s (%s)\n", version, commit)
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("o", "", "output key file (default: print to stdout)")
	pq := fs.Bool("pq", false, "generate post-quantum ML-KEM-768+X25519 hybrid keypair")
	force := fs.Bool("f", false, "overwrite existing output file")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	pub, content, err := generateKeyFile(*out, *pq, *force)
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Print(content)
		fmt.Fprintf(os.Stderr, "Public key: %s\n", pub)
		return nil
	}
	fmt.Fprintf(os.Stderr, "Key saved -> %s (0600)\nPublic key:  %s\n", *out, pub)
	return nil
}

func cmdLock(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	out := fs.String("o", "", "output file (default <folder>.lbx)")
	gen := fs.Bool("gen", false, "generate a strong Diceware passphrase")
	genWords := fs.Int("gen-words", 6, "word count for --gen (11 bits/word)")
	genCode := fs.Bool("gen-code", false, "generate a 160-bit base32 code passphrase instead of words")
	shred := fs.Bool("shred", false, "shred the original after a verified lock")
	passes := fs.Int("passes", 3, "overwrite passes for --shred")
	yes := fs.Bool("y", false, "don't ask before shredding")
	useGitignore := fs.Bool("gitignore", false, "skip files matching .gitignore rules")
	var recArgs, recFiles, idFiles, excludes stringSlice
	fs.Var(&recArgs, "r", "recipient public key (age1..., age1pq1..., ssh-..., github:<user>); repeatable")
	fs.Var(&recFiles, "R", "recipients file; repeatable")
	fs.Var(&idFiles, "i", "identity file for verifying public-key lock before --shred")
	fs.Var(&excludes, "exclude", "exclude glob pattern (repeatable, e.g. --exclude '*.tmp' --exclude .git)")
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

	var recipients []age.Recipient
	var verifyIDs []age.Identity

	if len(recArgs) > 0 || len(recFiles) > 0 {
		if *gen || *genCode {
			return errors.New("cannot combine --gen with -r/-R public-key recipients")
		}
		recipients, err = collectRecipients(recArgs, recFiles)
		if err != nil {
			return err
		}
		if len(idFiles) > 0 {
			verifyIDs, err = loadIdentities(idFiles)
			if err != nil {
				return err
			}
		}
	} else {
		var pass string
		if *genCode {
			pass = genCodePassphrase()
			fmt.Fprintf(os.Stderr, "Passphrase (write it down, it is not stored anywhere):\n\n    %s\n\n", pass)
		} else if *gen {
			pass = genPassphrase(*genWords)
			fmt.Fprintf(os.Stderr, "Passphrase (write it down, it is not stored anywhere):\n\n    %s\n\n", pass)
		} else if pass, err = readPassphrase(true); err != nil {
			return err
		}
		r, id, err := passKeys(pass)
		if err != nil {
			return err
		}
		recipients = []age.Recipient{r}
		verifyIDs = []age.Identity{id}
	}

	opts := archiveOptions{
		Excludes:     excludes,
		UseGitignore: *useGitignore,
	}
	total := measureTree(src, opts)
	pb := newProgress("locking", total)
	opts.Progress = pb

	if len(verifyIDs) > 0 {
		fmt.Fprintln(os.Stderr, "encrypting and verifying...")
	} else {
		fmt.Fprintln(os.Stderr, "encrypting to public key(s)...")
	}
	err = sealTo(src, *out, recipients, verifyIDs, opts)
	pb.Finish()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "locked -> %s\n", *out)
	if *shred {
		if len(verifyIDs) == 0 {
			fmt.Fprintln(os.Stderr, "warning: locked to public key(s) without -i; ciphertext was not decrypt-verified.")
		}
		return doShred(src, *passes, *yes)
	}
	fmt.Fprintf(os.Stderr, "original still at %s (run `lockbox shred %s` to destroy it)\n", src, src)
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	out := fs.String("o", "", "directory to unlock into (default: next to the .lbx)")
	shred := fs.Bool("shred", false, "shred the .lbx after unlocking")
	maxMB := fs.Int64("max-size", 0, "max uncompressed extraction size in MiB (default 10240)")
	var idFiles, onlyFiles stringSlice
	fs.Var(&idFiles, "i", "identity file (age key or SSH private key); repeatable")
	fs.Var(&onlyFiles, "file", "extract only matching file/dir path from vault; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := pos[0]
	if *out == "" {
		*out = filepath.Dir(src)
	}
	ids, err := resolveUnlockIdentities(idFiles)
	if err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	pb := newProgress("unlocking", 0)
	opts := extractOptions{
		OnlyFiles: onlyFiles,
		Progress:  pb,
	}
	if *maxMB > 0 {
		opts.MaxBytes = *maxMB << 20
	}
	final, err := openSealed(f, ids, *out, opts)
	pb.Finish()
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

func cmdLS(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	var idFiles stringSlice
	fs.Var(&idFiles, "i", "identity file (age key or SSH private key); repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	ids, err := resolveUnlockIdentities(idFiles)
	if err != nil {
		return err
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := listVault(f, ids)
	if err != nil {
		return err
	}
	var totalBytes int64
	var fileCount int
	for _, e := range entries {
		name := e.Name
		if e.Linkname != "" {
			name += " -> " + e.Linkname
		}
		fmt.Printf("%s  %9s  %s  %s\n",
			e.Mode.String(),
			humanBytes(e.Size),
			e.ModTime.Format("2006-01-02 15:04"),
			name)
		if !strings.HasSuffix(e.Name, "/") {
			fileCount++
			totalBytes += e.Size
		}
	}
	fmt.Fprintf(os.Stderr, "%d entries (%d files, %s uncompressed)\n", len(entries), fileCount, humanBytes(totalBytes))
	return nil
}

func cmdCat(args []string) error {
	fs := flag.NewFlagSet("cat", flag.ContinueOnError)
	var idFiles stringSlice
	fs.Var(&idFiles, "i", "identity file (age key or SSH private key); repeatable")
	pos, err := parse(fs, args, 2)
	if err != nil {
		return err
	}
	ids, err := resolveUnlockIdentities(idFiles)
	if err != nil {
		return err
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	return catVault(f, ids, pos[1], os.Stdout)
}

func cmdRekey(args []string) error {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	out := fs.String("o", "", "output file (default: rotate in place)")
	gen := fs.Bool("gen", false, "generate a new strong Diceware passphrase")
	genWords := fs.Int("gen-words", 6, "word count for --gen")
	genCode := fs.Bool("gen-code", false, "generate a 160-bit base32 code passphrase")
	var idFiles, recArgs, recFiles stringSlice
	fs.Var(&idFiles, "i", "current identity file to unlock vault; repeatable")
	fs.Var(&recArgs, "r", "new recipient public key; repeatable")
	fs.Var(&recFiles, "R", "new recipients file; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := pos[0]
	target := src
	if *out != "" {
		target = *out
	}

	// Unlock credentials for the existing vault.
	oldIDs, err := loadIdentities(idFiles)
	if err != nil {
		return err
	}
	if len(oldIDs) == 0 {
		pass, err := readPassphrasePrompt("Current passphrase: ", "", false, "LOCKBOX_PASSPHRASE")
		if err != nil {
			return err
		}
		_, id, err := passKeys(pass)
		if err != nil {
			return err
		}
		oldIDs = []age.Identity{id}
	}

	// New encryption credentials.
	var newRecipients []age.Recipient
	var verifyIDs []age.Identity
	if len(recArgs) > 0 || len(recFiles) > 0 {
		if *gen || *genCode {
			return errors.New("cannot combine --gen with -r/-R recipients")
		}
		newRecipients, err = collectRecipients(recArgs, recFiles)
		if err != nil {
			return err
		}
	} else {
		var newPass string
		if *genCode {
			newPass = genCodePassphrase()
			fmt.Fprintf(os.Stderr, "New passphrase (write it down, it is not stored anywhere):\n\n    %s\n\n", newPass)
		} else if *gen {
			newPass = genPassphrase(*genWords)
			fmt.Fprintf(os.Stderr, "New passphrase (write it down, it is not stored anywhere):\n\n    %s\n\n", newPass)
		} else if newPass, err = readPassphrasePrompt("New passphrase:     ", "Confirm new:        ", true, "LOCKBOX_NEW_PASSPHRASE"); err != nil {
			return err
		}
		r, id, err := passKeys(newPass)
		if err != nil {
			return err
		}
		newRecipients = []age.Recipient{r}
		verifyIDs = []age.Identity{id}
	}

	pb := newProgress("rekeying", 0)
	fmt.Fprintln(os.Stderr, "re-encrypting in memory (no plaintext written to disk)...")
	err = rekeyVault(src, target, oldIDs, newRecipients, verifyIDs, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "rekeyed -> %s\n", target)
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
	via := fs.String("via", "litterbox", "transport: litterbox, local, html, url, tailscale, or tor")
	expire := fs.String("expire", "24h", "litterbox expiry: 1h, 12h, 24h, 72h")
	addr := fs.String("addr", ":8787", "listen address for --via local / tailscale")
	downloads := fs.Int("downloads", 1, "for local/tailscale/tor: stop after N downloads (0 = until Ctrl-C)")
	qr := fs.Bool("qr", false, "print a scannable terminal QR code for the share link")
	noWeb := fs.Bool("no-web", false, "disable the in-browser decryptor UI on local/tailscale/tor shares")
	htmlOut := fs.String("o", "", "output file for --via html (default <name>.html)")
	putURL := fs.String("put-url", "", "HTTP PUT upload URL for --via url (e.g. S3/R2 presigned URL)")
	getURL := fs.String("get-url", "", "override download URL for --via url")
	torControl := fs.String("tor-control", "", "Tor ControlPort address for --via tor (default 127.0.0.1:9051)")
	torPass := fs.String("tor-pass", os.Getenv("TOR_CONTROL_PASSWORD"), "Tor ControlPort password")
	useGitignore := fs.Bool("gitignore", false, "skip files matching .gitignore rules")
	var excludes stringSlice
	fs.Var(&excludes, "exclude", "exclude glob pattern (repeatable)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := filepath.Clean(pos[0])
	if _, err := os.Lstat(src); err != nil {
		return err
	}

	// An existing .lbx is shared as-is: the recipient needs its passphrase/key.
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
		opts := archiveOptions{Excludes: excludes, UseGitignore: *useGitignore}
		pb := newProgress("encrypting", measureTree(src, opts))
		opts.Progress = pb
		fmt.Fprintln(os.Stderr, "encrypting...")
		err = sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, opts)
		pb.Finish()
		if err != nil {
			return err
		}
	}

	webUI := !*noWeb && key != nil
	label := filepath.Base(src)

	printQR := func(link string) {
		if q, err := renderQRTerminal(link); err == nil {
			fmt.Fprintln(os.Stderr)
			fmt.Fprint(os.Stderr, q)
			fmt.Fprintln(os.Stderr)
		} else {
			fmt.Fprintf(os.Stderr, "note: could not render QR (%v)\n", err)
		}
	}
	printLink := func(l string) string {
		full := buildShareLink(l, key)
		fmt.Println(full)
		return full
	}

	switch *via {
	case "litterbox":
		st, _ := os.Stat(blob)
		var sz int64
		if st != nil {
			sz = st.Size()
		}
		fmt.Fprintf(os.Stderr, "uploading encrypted file to litterbox.catbox.moe (expires in %s)...\n", *expire)
		link, err := uploadLitterbox(blob, *expire, newProgress("uploading", sz))
		if err != nil {
			return err
		}
		full := printLink(link)
		if *qr {
			printQR(full)
		}

	case "url":
		st, _ := os.Stat(blob)
		var sz int64
		if st != nil {
			sz = st.Size()
		}
		fmt.Fprintln(os.Stderr, "uploading encrypted file via HTTP PUT...")
		link, err := uploadPutURL(blob, *putURL, *getURL, newProgress("uploading", sz))
		if err != nil {
			return err
		}
		full := printLink(link)
		if *qr {
			printQR(full)
		}

	case "html":
		if key == nil {
			return errors.New("--via html requires a folder or file (creates a one-time browser-decryptable drop)")
		}
		outFile := *htmlOut
		if outFile == "" {
			outFile = defaultHTMLOutPath(src)
		}
		if err := writeHTMLDrop(blob, outFile, label); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "created offline zero-knowledge HTML drop -> %s\n", outFile)
		fmt.Fprintf(os.Stderr, "Open %s in any browser and paste this key (or append #<key> to the URL):\n\n", outFile)
		fmt.Println(key.String())
		if *qr {
			printQR(key.String())
		}
		return nil

	case "local":
		return serveLocal(blob, *addr, *downloads, webUI, label, nil, func(info localShareInfo) {
			fmt.Fprintln(os.Stderr, "serving on your network; anyone with the link can fetch it. Ctrl-C to stop.")
			for _, u := range info.RawURLs {
				fmt.Fprint(os.Stderr, "CLI:     ")
				printLink(u)
			}
			for _, u := range info.WebURLs {
				fmt.Fprint(os.Stderr, "Browser: ")
				full := buildShareLink(u, key)
				fmt.Fprintln(os.Stderr, full)
			}
			// Show QR code automatically for local browser shares (or when --qr is set).
			if *qr || webUI {
				target := info.RawURLs[0]
				if len(info.WebURLs) > 0 {
					target = info.WebURLs[0]
				}
				printQR(buildShareLink(target, key))
			}
		})

	case "tailscale":
		hosts, bindIP, err := tailscaleHosts()
		if err != nil {
			return err
		}
		listenAddr := *addr
		if strings.HasPrefix(listenAddr, ":") && bindIP != "" {
			listenAddr = net.JoinHostPort(bindIP, strings.TrimPrefix(listenAddr, ":"))
		}
		return serveLocal(blob, listenAddr, *downloads, webUI, label, hosts, func(info localShareInfo) {
			fmt.Fprintln(os.Stderr, "serving on your Tailscale network. Ctrl-C to stop.")
			for _, u := range info.RawURLs {
				fmt.Fprint(os.Stderr, "CLI:     ")
				printLink(u)
			}
			for _, u := range info.WebURLs {
				fmt.Fprint(os.Stderr, "Browser: ")
				fmt.Fprintln(os.Stderr, buildShareLink(u, key))
			}
			if *qr || webUI {
				target := info.RawURLs[0]
				if len(info.WebURLs) > 0 {
					target = info.WebURLs[0]
				}
				printQR(buildShareLink(target, key))
			}
		})

	case "tor":
		return serveTor(blob, *torControl, *torPass, *downloads, webUI, label, func(info localShareInfo) {
			fmt.Fprintln(os.Stderr, "serving via ephemeral Tor v3 onion service. Ctrl-C to stop.")
			for _, u := range info.RawURLs {
				fmt.Fprint(os.Stderr, "CLI:     ")
				printLink(u)
			}
			for _, u := range info.WebURLs {
				fmt.Fprint(os.Stderr, "Browser: ")
				fmt.Fprintln(os.Stderr, buildShareLink(u, key))
			}
			if *qr {
				target := info.RawURLs[0]
				if len(info.WebURLs) > 0 {
					target = info.WebURLs[0]
				}
				printQR(buildShareLink(target, key))
			}
		})

	default:
		return fmt.Errorf("unknown --via %q (expected litterbox, local, html, url, tailscale, or tor)", *via)
	}

	if key != nil {
		fmt.Fprintln(os.Stderr, "the key is in the link after '#'; it never reaches the server. Recipient runs: lockbox fetch '<link>'")
	} else {
		fmt.Fprintln(os.Stderr, "recipient runs: lockbox fetch '<link>' and enters the passphrase or passes -i <key>")
	}
	return nil
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	out := fs.String("o", ".", "directory to unlock into")
	maxMB := fs.Int64("max-size", 0, "max download/extraction size in MiB")
	var idFiles, onlyFiles stringSlice
	fs.Var(&idFiles, "i", "identity file (age key or SSH private key); repeatable")
	fs.Var(&onlyFiles, "file", "extract only matching file/dir path; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	var maxBytes int64
	if *maxMB > 0 {
		maxBytes = *maxMB << 20
	}
	f, key, err := fetchLink(pos[0], maxBytes, newProgress("downloading", 0))
	if err != nil {
		return err
	}
	defer f.Close()

	var ids []age.Identity
	if key != "" {
		id, err := age.ParseX25519Identity(key)
		if err != nil {
			return fmt.Errorf("bad key in link: %w", err)
		}
		ids = []age.Identity{id}
	} else {
		ids, err = resolveUnlockIdentities(idFiles)
		if err != nil {
			return err
		}
	}

	opts := extractOptions{
		OnlyFiles: onlyFiles,
		MaxBytes:  maxBytes,
		Progress:  newProgress("unlocking", 0),
	}
	final, err := openSealed(f, ids, *out, opts)
	opts.Progress.Finish()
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
	vh, err := inspectHeader(pos[0])
	if err != nil {
		return err
	}
	kind, _ := headerKind(pos[0])
	st, err := os.Stat(pos[0])
	if err != nil {
		return err
	}
	fmt.Printf("file:       %s\nsize:       %s\nformat:     %s\nlocked by:  %s\n",
		pos[0], humanBytes(st.Size()), vh.Version, kind)
	if len(vh.Recipients) > 0 {
		fmt.Println("recipients:")
		for i, r := range vh.Recipients {
			if r.Detail != "" {
				fmt.Printf("  %d. %s (%s)\n", i+1, r.Type, r.Detail)
			} else {
				fmt.Printf("  %d. %s\n", i+1, r.Type)
			}
		}
	}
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
