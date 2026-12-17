// lockbox: encrypt folders into a single .lbx file, shred originals, and
// share them by link.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/term"
)

var (
	version = "dev"
	commit  = "dev"
)

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	enableVT()
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	args, kerr := extractKeyfileFlag(args)
	if kerr != nil {
		printError(kerr)
		return 2
	}
	cfg = loadConfig()
	applyLook(cfg)
	if len(args) > 0 && args[0] != "config" {
		for _, w := range cfg.warnings {
			fmt.Fprintf(os.Stderr, "%s config %s %s\n", pe.paint(sWarn, glyph.warn), w, pe.paint(sDim, "(lockbox config edit)"))
		}
	}
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
			if err := runTUI(); err != nil {
				printError(err)
				return 1
			}
			return 0
		}
		printHelp(os.Stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) > 1 {
			if c := findCommand(args[1]); c != nil {
				return run([]string{c.name, "-h"})
			}
		}
		printHelp(os.Stdout)
		return 0
	case "version", "-v", "--version":
		fmt.Printf("lockbox %s (%s)\n", version, commit)
		return 0
	case "tui":
		args[0] = "ui"
	}
	c := findCommand(args[0])
	if c == nil {
		fmt.Fprintf(os.Stderr, "%s unknown command %q\n", pe.paint(sBad, glyph.fail), args[0])
		if s := suggest(args[0]); s != "" {
			hintf("did you mean 'lockbox %s'?", s)
		} else {
			hintf("run 'lockbox help' to see all commands")
		}
		return 2
	}
	err := c.run(args[1:])
	switch {
	case err == nil, errors.Is(err, errHelpShown):
		return 0
	case errors.As(err, new(*usageError)):
		printError(err)
		return 2
	default:
		printError(err)
		return 1
	}
}

// parse lets flags appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string, nPos int) ([]string, error) {
	c := findCommand(fs.Name())
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printCommandHelp(os.Stdout, po, c, fs)
				return nil, errHelpShown
			}
			return nil, &usageError{c.name, err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if nPos >= 0 && len(pos) != nPos {
		if len(pos) > nPos {
			return nil, &usageError{c.name, fmt.Sprintf("too many arguments: %s", strings.Join(pos[nPos:], " "))}
		}
		want := strings.Fields(c.args)
		return nil, &usageError{c.name, fmt.Sprintf("%s needs %s", c.name, strings.Join(want[len(pos):], " "))}
	}
	return pos, nil
}

func confirm(msg string) bool {
	fmt.Fprintf(os.Stderr, "%s %s Type %s to continue: ", pe.paint(sWarn, "?"), msg, pe.paint(sBold, "yes"))
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

func doShred(path string, passes int, yes bool) error {
	plan, err := planShred(path)
	if err != nil {
		return err
	}
	if !yes {
		hintf("%s", strings.ReplaceAll(shredNote, "\n      ", "\n  "))
		if !confirm(fmt.Sprintf("Permanently destroy %s (%d files, %s, %d passes)?",
			em(path), len(plan.files), humanBytes(plan.bytes), passes)) {
			return errors.New("aborted; nothing was shredded")
		}
	}
	pb := newProgress("shredding", plan.bytes*int64(passes))
	err = plan.run(passes, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	okf("shredded %s %s", em(path), pe.paint(sDim, glyph.gone))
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

// creds are what opened a vault, kept so the vault can be re-locked the same way.
type creds struct {
	ids  []age.Identity
	pass string // set when the vault is passphrase-locked
	vh   *vaultHeader
}

// unlockCreds picks credentials for a vault: -i files or LOCKBOX_IDENTITY,
// then (for key-locked vaults) the config's keys.identity, else a passphrase
// prompt. vh may be nil when the header isn't known yet.
func unlockCreds(idFiles []string, vh *vaultHeader, prompt string) (*creds, error) {
	ids, err := loadIdentities(idFiles)
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		return &creds{ids: ids, vh: vh}, nil
	}
	if vh != nil && !vh.hasScrypt() {
		if p := cfg.pathVal("keys.identity"); p != "" {
			ids, err := loadIdentities([]string{p})
			return &creds{ids: ids, vh: vh}, err
		}
		return nil, withHint(fmt.Errorf("this vault is locked to %s, not a passphrase", vh.kind()),
			"pass -i <private key file>, or set a default: lockbox config set keys.identity ~/.config/lockbox/key.txt")
	}
	pass, err := readPassphrasePrompt(prompt, "", false, "LOCKBOX_PASSPHRASE")
	if err != nil {
		return nil, err
	}
	_, id, err := passKeys(pass)
	if err != nil {
		return nil, err
	}
	return &creds{ids: []age.Identity{id}, pass: pass, vh: vh}, nil
}

func unlockIdentities(idFiles []string, vh *vaultHeader, prompt string) ([]age.Identity, error) {
	c, err := unlockCreds(idFiles, vh, prompt)
	if err != nil {
		return nil, err
	}
	return c.ids, nil
}

// vaultCredentials reads path's header and resolves credentials for it.
func vaultCredentials(path string, idFiles []string, prompt string) (*creds, error) {
	vh, err := inspectHeader(path)
	if err != nil {
		if _, serr := os.Stat(path); serr != nil {
			return nil, serr
		}
		return nil, withHint(fmt.Errorf("%s is not a lockbox vault", path), "vaults are age-encrypted files, usually ending in .lbx")
	}
	return unlockCreds(idFiles, vh, prompt)
}

func vaultIdentities(path string, idFiles []string, prompt string) ([]age.Identity, error) {
	c, err := vaultCredentials(path, idFiles, prompt)
	if err != nil {
		return nil, err
	}
	return c.ids, nil
}

// flagGiven reports whether name was set explicitly on the command line.
func flagGiven(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// sealedCard prints the outcome of a lock: where the vault is and what
// happened to the original.
func sealedCard(src, out string, verified bool, how string) {
	size := ""
	if st, err := os.Stat(out); err == nil {
		size = humanBytes(st.Size())
	}
	okf("sealed %s %s %s", em(src), pe.paint(sDim, glyph.arrow), em(out))
	detail := size + " · " + how
	if verified {
		detail += " · verified"
	}
	fmt.Fprintf(os.Stderr, "  %s %s %s\n", pe.paint(sDim, "vault   "), pe.paint(sAccent, glyph.vault), pe.paint(sDim, detail))
}

func originalLine(src string, shredded bool) {
	if shredded {
		fmt.Fprintf(os.Stderr, "  %s %s %s\n", pe.paint(sDim, "original"), pe.paint(sAccent, glyph.gone), pe.paint(sDim, "shredded"))
		return
	}
	fmt.Fprintf(os.Stderr, "  %s %s %s %s\n", pe.paint(sDim, "original"), pe.paint(sWarn, glyph.twin),
		pe.paint(sWarn, "still on disk"), pe.paint(sDim, "(lockbox shred "+src+")"))
}

// askYesNo asks a y/N question on the terminal; false when not interactive.
func askYesNo(q string) bool {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false
	}
	fmt.Fprintf(os.Stderr, "%s %s %s ", pe.paint(sWarn, glyph.ask), q, pe.paint(sDim, "[y/N]"))
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// newPassphrase picks the passphrase for lock/rekey: generated or typed.
func newPassphrase(gen, genCode bool, words int, title, prompt, confirmPrompt, envVar string) (string, error) {
	switch {
	case genCode:
		p := genCodePassphrase()
		showSecret(title, p)
		return p, nil
	case gen:
		p := genPassphrase(words)
		showSecret(title, p)
		return p, nil
	default:
		return readPassphrasePrompt(prompt, confirmPrompt, true, envVar)
	}
}

func cmdKeygen(args []string) error {
	fs := newFlags("keygen")
	out := fs.String("o", "", "write the key to `file` (default: print to stdout)")
	pq := fs.Bool("pq", false, "post-quantum ML-KEM-768+X25519 hybrid key")
	force := fs.Bool("f", false, "overwrite an existing key file")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	pub, content, err := generateKeyFile(*out, *pq, *force)
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Print(content)
		fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sDim, "public key:"), pub)
		return nil
	}
	okf("key saved to %s %s", em(*out), pe.paint(sDim, "(mode 0600)"))
	fmt.Fprintf(os.Stderr, "  %s %s\n", pe.paint(sDim, "public key:"), pub)
	hintf("share the public key; lock to it with: lockbox lock <path> -r %s", pub)
	return nil
}

func cmdLock(args []string) error {
	fs := newFlags("lock")
	out := fs.String("o", "", "output `file` (default <path>.lbx)")
	gen := fs.Bool("gen", cfg.boolean("lock.generate"), "generate a strong Diceware passphrase")
	genWords := fs.Int("gen-words", cfg.integer("lock.words"), "`N` words for --gen (11 bits each)")
	genCode := fs.Bool("gen-code", false, "generate a 160-bit base32 code instead of words")
	shred := fs.Bool("shred", false, "shred the original once the vault is verified")
	passes := fs.Int("passes", cfg.integer("lock.passes"), "overwrite `N` passes for --shred")
	yes := fs.Bool("y", false, "don't ask before shredding")
	useGitignore := fs.Bool("gitignore", false, "skip files matching .gitignore rules")
	var recArgs, recFiles, idFiles, excludes stringSlice
	fs.Var(&recArgs, "r", "lock to a public `key`: age1..., age1pq1..., ssh-..., github:<user> (repeatable)")
	fs.Var(&recFiles, "R", "lock to every key in `file` (repeatable)")
	fs.Var(&idFiles, "i", "private `key` used to verify a public-key lock before --shred")
	fs.Var(&excludes, "exclude", "skip paths matching `glob` (repeatable)")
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
		return withHint(fmt.Errorf("%s already exists", *out), "choose another name with -o <file>")
	}

	var recipients []age.Recipient
	var verifyIDs []age.Identity

	if len(recArgs) > 0 || len(recFiles) > 0 {
		if flagGiven(fs, "gen") && *gen || *genCode {
			return &usageError{"lock", "--gen can't be combined with -r/-R public keys"}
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
		pass, err := newPassphrase(*gen, *genCode, *genWords, "Your passphrase", "Passphrase: ", "Confirm:    ", "LOCKBOX_PASSPHRASE")
		if err != nil {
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
	label := "encrypting"
	if len(verifyIDs) > 0 {
		label = "encrypting + verifying"
	}
	pb := newProgress(label, measureTree(src, opts))
	opts.Progress = pb
	err = sealTo(src, *out, recipients, verifyIDs, opts)
	pb.Finish()
	if err != nil {
		return err
	}
	how := "passphrase"
	if len(recArgs)+len(recFiles) > 0 {
		how = "public key"
	}
	sealedCard(src, *out, len(verifyIDs) > 0, how)

	// --shred on the command line wins; otherwise lock.shred decides.
	doIt := *shred
	if !flagGiven(fs, "shred") {
		switch cfg.str("lock.shred") {
		case "always":
			doIt = true
			hintf("shredding the original (lock.shred = always in config)")
		case "ask":
			doIt = askYesNo("Shred the original " + src + " now?")
			if doIt {
				*yes = true
			}
		}
	}
	if doIt {
		if len(verifyIDs) == 0 {
			warnf("locked to public key(s) without -i, so the vault couldn't be test-decrypted")
		}
		if err := doShred(src, *passes, *yes); err != nil {
			originalLine(src, false)
			return err
		}
		return nil
	}
	originalLine(src, false)
	return nil
}

func cmdUnlock(args []string) error {
	fs := newFlags("unlock")
	out := fs.String("o", "", "extract into `dir` (default: next to the vault)")
	shred := fs.Bool("shred", false, "shred the .lbx after unlocking")
	maxMB := fs.Int64("max-size", 0, "max uncompressed size in `MiB` (default 10240)")
	var idFiles, onlyFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	fs.Var(&onlyFiles, "file", "extract only this `path` from the vault; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := pos[0]
	if *out == "" {
		*out = filepath.Dir(src)
	}
	ids, err := vaultIdentities(src, idFiles, "Passphrase: ")
	if err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	var total int64
	if st, err := f.Stat(); err == nil {
		total = st.Size()
	}
	pb := newProgress("decrypting", total)
	opts := extractOptions{OnlyFiles: onlyFiles}
	if *maxMB > 0 {
		opts.MaxBytes = *maxMB << 20
	}
	final, err := openSealed(&progressReader{r: f, pb: pb}, ids, *out, opts)
	pb.Finish()
	f.Close()
	if err != nil {
		return err
	}
	okf("unlocked %s → %s", em(src), em(final))
	if *shred {
		return doShred(src, 1, true)
	}
	return nil
}

func cmdLS(args []string) error {
	fs := newFlags("ls")
	var idFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	ids, err := vaultIdentities(pos[0], idFiles, "Passphrase: ")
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
		dir := strings.HasSuffix(e.Name, "/")
		name := cleanText(e.Name)
		switch {
		case dir:
			name = po.paint(sAccent+";1", name)
		case e.Linkname != "":
			name = po.paint(sFG, name) + po.paint(sDim, " → "+cleanText(e.Linkname))
		}
		fmt.Printf("%s  %9s  %s  %s\n",
			po.paint(sDim, e.Mode.String()),
			humanBytes(e.Size),
			po.paint(sDim, e.ModTime.Format("2006-01-02 15:04")),
			name)
		if !dir {
			fileCount++
			totalBytes += e.Size
		}
	}
	fmt.Fprintln(os.Stderr, pe.paint(sDim, fmt.Sprintf("%d entries · %d files · %s uncompressed", len(entries), fileCount, humanBytes(totalBytes))))
	return nil
}

func cmdCat(args []string) error {
	fs := newFlags("cat")
	clip := fs.Bool("clip", false, "copy to the clipboard instead of printing (trailing newline dropped)")
	clearAfter := fs.Int("clear", 30, "with --clip: clear the clipboard after `N` seconds (0 = never)")
	var idFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	pos, err := parse(fs, args, 2)
	if err != nil {
		return err
	}
	if *clip {
		return catToClipboard(pos[0], pos[1], idFiles, *clearAfter)
	}
	ids, err := vaultIdentities(pos[0], idFiles, "Passphrase: ")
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
	fs := newFlags("rekey")
	out := fs.String("o", "", "write to `file` instead of rotating in place")
	gen := fs.Bool("gen", cfg.boolean("lock.generate"), "generate a new Diceware passphrase")
	genWords := fs.Int("gen-words", cfg.integer("lock.words"), "`N` words for --gen")
	genCode := fs.Bool("gen-code", false, "generate a 160-bit base32 code passphrase")
	var idFiles, recArgs, recFiles stringSlice
	fs.Var(&idFiles, "i", "current private `key` file; repeatable")
	fs.Var(&recArgs, "r", "new recipient public `key`; repeatable")
	fs.Var(&recFiles, "R", "new recipients `file`; repeatable")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := pos[0]
	target := src
	if *out != "" {
		target = *out
	}
	if _, err := os.Stat(src); err != nil {
		return err
	}

	// Unlock credentials for the existing vault.
	oldIDs, err := vaultIdentities(src, idFiles, "Current passphrase: ")
	if err != nil {
		return err
	}

	// New encryption credentials.
	var newRecipients []age.Recipient
	var verifyIDs []age.Identity
	if len(recArgs) > 0 || len(recFiles) > 0 {
		if flagGiven(fs, "gen") && *gen || *genCode {
			return &usageError{"rekey", "--gen can't be combined with -r/-R recipients"}
		}
		newRecipients, err = collectRecipients(recArgs, recFiles)
		if err != nil {
			return err
		}
	} else {
		newPass, err := newPassphrase(*gen, *genCode, *genWords, "Your new passphrase", "New passphrase:     ", "Confirm new:        ", "LOCKBOX_NEW_PASSPHRASE")
		if err != nil {
			return err
		}
		r, id, err := passKeys(newPass)
		if err != nil {
			return err
		}
		newRecipients = []age.Recipient{r}
		verifyIDs = []age.Identity{id}
	}

	pb := newProgress("re-encrypting in memory", 0)
	err = rekeyVault(src, target, oldIDs, newRecipients, verifyIDs, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	okf("rekeyed %s %s", em(target), pe.paint(sDim, "· no plaintext touched disk"))
	return nil
}

func cmdShred(args []string) error {
	fs := newFlags("shred")
	passes := fs.Int("passes", cfg.integer("lock.passes"), "overwrite `N` passes")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *passes < 1 {
		return &usageError{"shred", "--passes must be at least 1"}
	}
	return doShred(pos[0], *passes, *yes)
}

func cmdShare(args []string) error {
	fs := newFlags("share")
	via := fs.String("via", cfg.str("share.via"), "`transport`: litterbox, local, html, url, tailscale or tor")
	expire := fs.String("expire", cfg.str("share.expire"), "litterbox expiry: 1h, 12h, 24h or 72h")
	addr := fs.String("addr", ":8787", "listen `address` for local / tailscale")
	downloads := fs.Int("downloads", cfg.integer("share.downloads"), "local/tailscale/tor: stop after `N` downloads (0 = until Ctrl-C)")
	qr := fs.Bool("qr", false, "print a scannable QR code of the link")
	noWeb := fs.Bool("no-web", false, "don't serve the in-browser decryptor")
	htmlOut := fs.String("o", "", "output `file` for --via html (default <name>.html)")
	putURL := fs.String("put-url", "", "HTTP PUT upload `URL` for --via url (S3/R2 presigned)")
	getURL := fs.String("get-url", "", "download `URL` to hand out for --via url")
	torControl := fs.String("tor-control", "", "Tor ControlPort `address` (default 127.0.0.1:9051)")
	torPass := fs.String("tor-pass", os.Getenv("TOR_CONTROL_PASSWORD"), "Tor ControlPort `password`")
	useGitignore := fs.Bool("gitignore", false, "skip files matching .gitignore rules")
	var excludes stringSlice
	fs.Var(&excludes, "exclude", "skip paths matching `glob` (repeatable)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	src := filepath.Clean(pos[0])
	if _, err := os.Lstat(src); err != nil {
		return err
	}
	switch *via {
	case "litterbox", "url", "html", "local", "tailscale", "tor":
	default:
		return &usageError{"share", fmt.Sprintf("unknown --via %q (expected litterbox, local, html, url, tailscale or tor)", *via)}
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
		err = sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, opts)
		pb.Finish()
		if err != nil {
			return err
		}
		okf("encrypted %s with a one-time key", em(src))
	} else {
		stepf("sharing existing vault %s as-is %s", em(src), pe.paint(sDim, "(recipient needs its passphrase or key)"))
	}

	webUI := !*noWeb && key != nil
	label := filepath.Base(src)

	printQR := func(link string) {
		if q, err := renderQRTerminal(link); err == nil {
			fmt.Fprintln(os.Stderr)
			fmt.Fprint(os.Stderr, indentLines(q, "  "))
			fmt.Fprintln(os.Stderr)
		} else {
			warnf("could not render QR code: %v", err)
		}
	}
	// The link goes to stdout (pipeable); decoration goes to stderr.
	printLink := func(tag, l string) string {
		full := buildShareLink(l, key)
		fmt.Fprintf(os.Stderr, "  %s ", pe.paint(sDim, fmt.Sprintf("%-8s", tag)))
		fmt.Println(po.paint(sFG, full))
		return full
	}
	serveReady := func(where string, autoQR bool) func(localShareInfo) {
		return func(info localShareInfo) {
			okf("serving on %s %s", where, pe.paint(sDim, "· Ctrl-C to stop"))
			fmt.Fprintln(os.Stderr)
			// With the web UI on, one link works in a browser and with lockbox fetch.
			urls := info.RawURLs
			if len(info.WebURLs) > 0 {
				urls = info.WebURLs
			}
			for _, u := range urls {
				printLink("link", u)
			}
			if *qr || autoQR {
				target := info.RawURLs[0]
				if len(info.WebURLs) > 0 {
					target = info.WebURLs[0]
				}
				printQR(buildShareLink(target, key))
			}
			if *downloads > 0 {
				hintf("stops after %d download(s)", *downloads)
			}
		}
	}

	switch *via {
	case "litterbox":
		stepf("uploading to litterbox.catbox.moe %s", pe.paint(sDim, "(expires in "+*expire+")"))
		link, err := uploadLitterbox(blob, *expire, newProgress("uploading", fileSize(blob)))
		if err != nil {
			return err
		}
		okf("uploaded")
		fmt.Fprintln(os.Stderr)
		full := printLink("link", link)
		if *qr {
			printQR(full)
		}

	case "url":
		stepf("uploading via HTTP PUT")
		link, err := uploadPutURL(blob, *putURL, *getURL, newProgress("uploading", fileSize(blob)))
		if err != nil {
			return err
		}
		okf("uploaded")
		fmt.Fprintln(os.Stderr)
		full := printLink("link", link)
		if *qr {
			printQR(full)
		}

	case "html":
		if key == nil {
			return withHint(errors.New("--via html can't wrap an existing vault"), "share the original file or folder instead")
		}
		outFile := *htmlOut
		if outFile == "" {
			outFile = defaultHTMLOutPath(src)
		}
		if _, err := os.Lstat(outFile); err == nil {
			return withHint(fmt.Errorf("%s already exists", outFile), "choose another name with -o <file>")
		}
		if err := writeHTMLDrop(blob, outFile, label); err != nil {
			return err
		}
		okf("created offline HTML drop %s", em(outFile))
		hintf("open it in any browser and paste this key (or append #<key> to its URL):")
		fmt.Fprintln(os.Stderr)
		fmt.Fprint(os.Stderr, "  ")
		fmt.Println(po.paint(sFG, key.String()))
		if *qr {
			printQR(key.String())
		}
		fmt.Fprintln(os.Stderr)
		hintf("send the file and the key over different channels")
		return nil

	case "local":
		return serveLocal(blob, *addr, *downloads, webUI, label, nil, serveReady("your local network", webUI))

	case "tailscale":
		hosts, bindIP, err := tailscaleHosts()
		if err != nil {
			return err
		}
		listenAddr := *addr
		if strings.HasPrefix(listenAddr, ":") && bindIP != "" {
			listenAddr = net.JoinHostPort(bindIP, strings.TrimPrefix(listenAddr, ":"))
		}
		return serveLocal(blob, listenAddr, *downloads, webUI, label, hosts, serveReady("your tailnet", webUI))

	case "tor":
		return serveTor(blob, *torControl, *torPass, *downloads, webUI, label, serveReady("an ephemeral Tor onion service", false))
	}

	fmt.Fprintln(os.Stderr)
	if key != nil {
		hintf("the key rides after '#' and never reaches the server")
		hintf("recipient runs: lockbox fetch '<link>'")
	} else {
		hintf("recipient runs: lockbox fetch '<link>' and enters the passphrase (or -i <key>)")
	}
	return nil
}

func cmdFetch(args []string) error {
	fs := newFlags("fetch")
	out := fs.String("o", ".", "extract into `dir`")
	maxMB := fs.Int64("max-size", 0, "max download/extract size in `MiB`")
	var idFiles, onlyFiles stringSlice
	fs.Var(&idFiles, "i", "private `key` file (age or SSH); repeatable")
	fs.Var(&onlyFiles, "file", "extract only this `path`; repeatable")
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
		vh, _ := parseHeader(io.NewSectionReader(f, 0, 128<<10))
		ids, err = unlockIdentities(idFiles, vh, "Passphrase: ")
		if err != nil {
			return err
		}
	}

	opts := extractOptions{OnlyFiles: onlyFiles, MaxBytes: maxBytes}
	final, err := openSealed(f, ids, *out, opts)
	if err != nil {
		return err
	}
	okf("fetched → %s", em(final))
	return nil
}

func cmdInfo(args []string) error {
	fs := newFlags("info")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	st, err := os.Stat(pos[0])
	if err != nil {
		return err
	}
	vh, err := inspectHeader(pos[0])
	if err != nil {
		return withHint(fmt.Errorf("%s is not a lockbox vault", pos[0]), "vaults are age-encrypted files, usually ending in .lbx")
	}
	kind, _ := headerKind(pos[0])
	k := func(s string) string { return po.paint(sDim, fmt.Sprintf("%-11s", s)) }
	fmt.Printf("%s %s\n", k("file"), po.paint(sBold, pos[0]))
	fmt.Printf("%s %s\n", k("size"), humanBytes(st.Size()))
	fmt.Printf("%s %s\n", k("format"), vh.Version)
	fmt.Printf("%s %s\n", k("locked by"), po.paint(sAccent, kind))
	for i, r := range vh.Recipients {
		label := ""
		if i == 0 {
			label = "recipients"
		}
		line := r.Type
		if r.Detail != "" {
			line += po.paint(sDim, " · "+r.Detail)
		}
		fmt.Printf("%s %d. %s\n", k(label), i+1, line)
	}
	return nil
}

// catToClipboard copies one file from a vault to the clipboard and clears
// it again after clearAfter seconds (or on Ctrl-C).
func catToClipboard(vault, name string, idFiles []string, clearAfter int) error {
	if _, _, err := clipboardCmds(); err != nil {
		return err
	}
	ids, err := vaultIdentities(vault, idFiles, "Passphrase: ")
	if err != nil {
		return err
	}
	f, err := os.Open(vault)
	if err != nil {
		return err
	}
	defer f.Close()
	const limit = 1 << 20
	var buf limitedBuffer
	buf.max = limit
	if err := catVault(f, ids, name, &buf); err != nil {
		if errors.Is(err, errTooBig) {
			return withHint(fmt.Errorf("%s is over 1 MiB; too big for the clipboard", name), "use lockbox cat or unlock --file instead")
		}
		return err
	}
	val := clipValue(buf.b)
	defer clear(buf.b)
	if err := clipboardWrite(val); err != nil {
		return err
	}
	if clearAfter <= 0 {
		okf("copied %s %s", em(name), pe.paint(sDim, fmt.Sprintf("(%s) · not auto-cleared", humanBytes(int64(len(val))))))
		return nil
	}
	okf("copied %s %s", em(name), pe.paint(sDim, fmt.Sprintf("(%s) · clears in %ds · Ctrl-C clears now", humanBytes(int64(len(val))), clearAfter)))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-time.After(time.Duration(clearAfter) * time.Second):
	case <-sig:
	}
	if clipboardClearIf(val) {
		okf("clipboard cleared")
	} else {
		hintf("clipboard changed since; left it alone")
	}
	return nil
}

var errTooBig = errors.New("too big")

type limitedBuffer struct {
	b   []byte
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if len(l.b)+len(p) > l.max {
		return 0, errTooBig
	}
	l.b = append(l.b, p...)
	return len(p), nil
}

func fileSize(path string) int64 {
	if st, err := os.Stat(path); err == nil {
		return st.Size()
	}
	return 0
}

func indentLines(s, prefix string) string {
	lines := strings.SplitAfter(s, "\n")
	var b strings.Builder
	for _, l := range lines {
		if l != "" {
			b.WriteString(prefix + l)
		}
	}
	return b.String()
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
