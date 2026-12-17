package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

// ---- colour ----

// Semantic styles. Defaults come from the house palette in help.go; the
// config's look.theme / look.accent can change them (see applyLook).
var (
	sAccent = "38;2;" + cEmerald
	sAccDim = "38;2;" + cEmeraldDim
	sGood   = "38;2;" + cEmerald
	sWarn   = "38;2;" + cAmber
	sBad    = "1;38;2;" + cAmber
	sFG     = "38;2;" + cFG
	sMuted  = "38;2;" + cMuted
	sDim    = "38;2;" + cDim
	sTrack  = "38;2;" + cBorder
	sBold   = "1"
)

// glyphSet holds every symbol lockbox draws, so look.symbols = ascii can
// swap them for terminals with limited fonts.
type glyphSet struct {
	ok, fail, step, warn, ask string
	vault, twin, gone         string // ◆ sealed · ◇ plaintext twin · ∅ shredded
	sel, dir, file, up, here  string
	home, arrow, bullet, mask string
	cursor, check             string
	fill                      string
	boxTL, boxTR, boxBL       string
	boxBR, boxH, boxV, rule   string
	spinner                   []string
}

var unicodeGlyphs = glyphSet{
	ok: "✓", fail: "✗", step: "›", warn: "!", ask: "?",
	vault: "◆", twin: "◇", gone: "∅",
	sel: "▌", dir: "▸", file: "·", up: "↰", here: "✓",
	home: "⌂", arrow: "→", bullet: "•", mask: "•", cursor: "▏", check: "✓",
	fill:  "━",
	boxTL: "╭", boxTR: "╮", boxBL: "╰", boxBR: "╯", boxH: "─", boxV: "│", rule: "─",
	spinner: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
}

var asciiGlyphs = glyphSet{
	ok: "ok", fail: "x", step: ">", warn: "!", ask: "?",
	vault: "[L]", twin: "[!]", gone: "[-]",
	sel: ">", dir: "+", file: "-", up: "^", here: "*",
	home: "@", arrow: "->", bullet: "*", mask: "*", cursor: "_", check: "x",
	fill:  "=",
	boxTL: "+", boxTR: "+", boxBL: "+", boxBR: "+", boxH: "-", boxV: "|", rule: "-",
	spinner: []string{"|", "/", "-", "\\"},
}

var glyph = unicodeGlyphs

// applyLook applies the look.* settings to styles, symbols and colour.
func applyLook(c *config) {
	glyph = unicodeGlyphs
	if c.str("look.symbols") == "ascii" {
		glyph = asciiGlyphs
	}
	spinnerFrames = glyph.spinner
	switch c.str("look.theme") {
	case "mono":
		sAccent, sAccDim, sGood, sWarn, sBad = "1", "1", "1", "1", "1;4"
		sFG, sMuted, sDim, sTrack = "", "", "2", "2"
	default:
		sAccent, sAccDim, sGood = "38;2;"+cEmerald, "38;2;"+cEmeraldDim, "38;2;"+cEmerald
		sWarn, sBad = "38;2;"+cAmber, "1;38;2;"+cAmber
		sFG, sMuted, sDim, sTrack = "38;2;"+cFG, "38;2;"+cMuted, "38;2;"+cDim, "38;2;"+cBorder
		if a := c.str("look.accent"); hexColor.MatchString(a) {
			r, _ := strconv.ParseUint(a[1:3], 16, 8)
			g, _ := strconv.ParseUint(a[3:5], 16, 8)
			b, _ := strconv.ParseUint(a[5:7], 16, 8)
			sAccent = fmt.Sprintf("38;2;%d;%d;%d", r, g, b)
			sGood = sAccent
			sAccDim = fmt.Sprintf("38;2;%d;%d;%d", r*3/4, g*3/4, b*3/4)
		}
	}
	pe, po = colorFor(os.Stderr), colorFor(os.Stdout)
}

// paint wraps s in an SGR style when colour is on.
func (p painter) paint(style, s string) string {
	if !p || s == "" || style == "" {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

func colorFor(f *os.File) painter {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" || os.Getenv("CLICOLOR_FORCE") != "" {
		return true
	}
	switch cfg.str("look.color") {
	case "always":
		return true
	case "never":
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return painter(term.IsTerminal(int(f.Fd())))
}

var (
	pe = colorFor(os.Stderr) // stderr painter
	po = colorFor(os.Stdout) // stdout painter
)

// notices receives incidental warnings from deep inside the engine (skipped
// files, download events). The TUI redirects it so the screen isn't clobbered.
var notices io.Writer = os.Stderr

// ---- status lines (stderr) ----

func okf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sGood, glyph.ok), fmt.Sprintf(format, a...))
}

func stepf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sAccent, glyph.step), fmt.Sprintf(format, a...))
}

func warnf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sWarn, glyph.warn), fmt.Sprintf(format, a...))
}

func hintf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "  %s\n", pe.paint(sDim, fmt.Sprintf(format, a...)))
}

// em highlights a path or value in stderr output.
func em(s string) string { return pe.paint(sBold, s) }

// showSecret prints a passphrase in a box so it is easy to copy and hard to miss.
func showSecret(title, secret string) {
	w := utf8.RuneCountInString(secret) + 4
	bar := strings.Repeat(glyph.boxH, w)
	fmt.Fprintf(os.Stderr, "\n  %s\n\n", pe.paint(sBold, title))
	fmt.Fprintf(os.Stderr, "    %s\n", pe.paint(sAccent, glyph.boxTL+bar+glyph.boxTR))
	fmt.Fprintf(os.Stderr, "    %s  %s  %s\n", pe.paint(sAccent, glyph.boxV), pe.paint(sBold, secret), pe.paint(sAccent, glyph.boxV))
	fmt.Fprintf(os.Stderr, "    %s\n\n", pe.paint(sAccent, glyph.boxBL+bar+glyph.boxBR))
	hintf("Write it down now. It isn't stored anywhere; lose it and the vault is gone.")
	fmt.Fprintln(os.Stderr)
}

// cleanText replaces control characters so names and contents read from a
// vault can't inject terminal escape sequences.
func cleanText(s string) string {
	if !strings.ContainsFunc(s, isUnsafeRune) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isUnsafeRune(r) {
			return '?'
		}
		return r
	}, s)
}

func isUnsafeRune(r rune) bool {
	return r == utf8.RuneError || (unicode.IsControl(r) && r != '\t') || r == '‮' || r == '‭'
}

// ---- commands & help ----

type command struct {
	name     string
	args     string // positional synopsis, e.g. "<path>"
	summary  string
	group    string
	examples []string
	run      func([]string) error
}

var commands []*command

func init() {
	commands = []*command{
		{name: "lock", args: "<path>", group: "Vaults", run: cmdLock,
			summary: "Encrypt a file or folder into a .lbx vault",
			examples: []string{
				"lockbox lock secrets/ --gen",
				"lockbox lock secrets/ -r github:alice --shred",
				"lockbox lock project/ --gitignore --exclude '*.log'",
			}},
		{name: "unlock", args: "<file.lbx>", group: "Vaults", run: cmdUnlock,
			summary: "Decrypt and extract a vault",
			examples: []string{
				"lockbox unlock secrets.lbx",
				"lockbox unlock secrets.lbx --file keys/api.env -o ./restored",
				"lockbox unlock secrets.lbx -i ~/.ssh/id_ed25519",
			}},
		{name: "ls", args: "<file.lbx>", group: "Vaults", run: cmdLS,
			summary:  "List a vault's contents in memory (nothing touches disk)",
			examples: []string{"lockbox ls secrets.lbx"}},
		{name: "cat", args: "<file.lbx> <path>", group: "Vaults", run: cmdCat,
			summary:  "Print one file from a vault to stdout",
			examples: []string{"lockbox cat secrets.lbx .env | grep API_KEY"}},
		{name: "info", args: "<file.lbx>", group: "Vaults", run: cmdInfo,
			summary:  "Show how a vault is locked (no passphrase needed)",
			examples: []string{"lockbox info secrets.lbx"}},
		{name: "rekey", args: "<file.lbx>", group: "Vaults", run: cmdRekey,
			summary: "Change a vault's passphrase or recipients in place",
			examples: []string{
				"lockbox rekey secrets.lbx --gen",
				"lockbox rekey secrets.lbx -r age1... -r github:bob",
			}},
		{name: "share", args: "<path|file.lbx>", group: "Sharing", run: cmdShare,
			summary: "Send via temporary link, LAN QR code, HTML drop, Tailscale or Tor",
			examples: []string{
				"lockbox share secrets/                 # 24h link, key stays in the #fragment",
				"lockbox share secrets/ --via local     # QR code for a phone on your Wi-Fi",
				"lockbox share secrets/ --via html      # self-decrypting offline .html file",
			}},
		{name: "fetch", args: "<link>", group: "Sharing", run: cmdFetch,
			summary:  "Download and unlock a share link",
			examples: []string{"lockbox fetch 'https://litter.catbox.moe/abc.lbx#AGE-SECRET-KEY-1...'"}},
		{name: "keygen", args: "", group: "Keys & cleanup", run: cmdKeygen,
			summary:  "Create an age key pair (--pq for post-quantum)",
			examples: []string{"lockbox keygen -o ~/.config/lockbox/key.txt", "lockbox keygen --pq"}},
		{name: "shred", args: "<path>", group: "Keys & cleanup", run: cmdShred,
			summary:  "Overwrite and delete a file or folder",
			examples: []string{"lockbox shred old-secrets/"}},
		{name: "open", args: "<file.lbx>", group: "Vaults", run: cmdOpen,
			summary: "Unlock into a private temp folder, edit, then re-lock the changes",
			examples: []string{
				"lockbox open notes.lbx            # press Enter when done",
				"lockbox open notes.lbx --shell    # exit the shell to re-lock",
				"lockbox open notes.lbx --reveal   # show it in Finder / Explorer",
			}},
		{name: "add", args: "<file.lbx> <path>...", group: "Vaults", run: cmdAdd,
			summary:  "Add files to a vault without unlocking it to disk",
			examples: []string{"lockbox add secrets.lbx new.env", "lockbox add secrets.lbx scans/ --to docs"}},
		{name: "rm", args: "<file.lbx> <path>...", group: "Vaults", run: cmdRm,
			summary:  "Remove files from a vault without unlocking it to disk",
			examples: []string{"lockbox rm secrets.lbx old.env", "lockbox rm secrets.lbx docs/drafts"}},
		{name: "verify", args: "<file.lbx>...", group: "Vaults", run: cmdVerify,
			summary:  "Fully check vaults decrypt and are intact (writes nothing)",
			examples: []string{"lockbox verify secrets.lbx", "lockbox verify /Volumes/USB/*.lbx"}},
		{name: "drive", args: "[list|status|seal|kit] [drive]", group: "Vaults", run: cmdDrive,
			summary: "Seal a whole USB drive into a vault and/or add the cross-platform unlock kit",
			examples: []string{
				"lockbox drive                      # list mounted drives",
				"lockbox drive seal USB --gen       # vault everything, shred originals",
				"lockbox drive seal USB --keep --kit",
				"lockbox drive kit USB              # just the unlock kit",
				"lockbox drive status USB",
			}},
		{name: "stash", args: "[create|put|ls|open|find] ...", group: "Vaults", run: cmdStash,
			summary: "Hidden two-passphrase container for a USB drive (decoy + secret volume)",
			examples: []string{
				"lockbox stash create USB --decoy ~/vacation --secret ~/real",
				"lockbox stash create USB --size 8G --hidden 3G",
				"lockbox stash open /Volumes/USB/~WRL1234.tmp -o ./out   # passphrase picks the volume",
				"lockbox stash put /Volumes/USB/~WRL1234.tmp ./newfiles",
				"lockbox stash find USB            # locate a container you forgot the name of",
			}},
		{name: "keyfile", args: "create <folder|drive>", group: "Keys & cleanup", run: cmdKeyfile,
			summary: "Make a key file to use as a second factor (--keyfile on any command)",
			examples: []string{
				"lockbox keyfile create /Volumes/USB",
				"lockbox lock secrets/ --keyfile /Volumes/USB/lockbox.key",
				"LOCKBOX_KEYFILE=/Volumes/USB/lockbox.key lockbox unlock secrets.lbx",
			}},
		{name: "guard", args: "arm <drive>", group: "Keys & cleanup", run: cmdGuard,
			summary: "Watch a USB stick; if it's removed, destroy open sessions and clipboard (usbkill-style)",
			examples: []string{
				"lockbox guard arm USB",
				"lockbox guard arm USB --wipe ~/work/decrypted --poweroff",
				"lockbox guard arm USB --test      # dry run",
			}},
		{name: "status", args: "[dir]", group: "Vaults", run: cmdStatus,
			summary:  "Show vaults in a folder and any originals still on disk",
			examples: []string{"lockbox status", "lockbox status ~/Documents -r"}},
		{name: "config", args: "[list|get|set|unset|edit|path]", group: "", run: cmdConfig,
			summary: "Show or change settings (~/.config/lockbox/config)",
			examples: []string{
				"lockbox config                       # every setting and where it came from",
				"lockbox config set lock.words 8",
				"lockbox config set look.theme mono",
				"lockbox config edit                  # open the file in $EDITOR",
			}},
		{name: "ui", group: "", run: func([]string) error { return runTUI() },
			summary: "Open the interactive app (same as running lockbox with no arguments)"},
	}
}

func findCommand(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
	}
	return nil
}

func printCommandHelp(w io.Writer, p painter, c *command, fs *flag.FlagSet) {
	fmt.Fprintf(w, "%s\n\n", c.summary+".")
	fmt.Fprintf(w, "%s\n  lockbox %s", p.paint(sBold, "Usage"), c.name)
	if c.args != "" {
		fmt.Fprintf(w, " %s", c.args)
	}
	fmt.Fprintln(w, " [flags]")

	type row struct{ left, right string }
	var rows []row
	width := 0
	var all []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) { all = append(all, f) })
	sort.Slice(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	for _, f := range all {
		name, usage := flag.UnquoteUsage(f)
		left := "--" + f.Name
		if len(f.Name) == 1 {
			left = "-" + f.Name
		}
		if name != "" {
			left += " <" + name + ">"
		}
		if d := f.DefValue; d != "" && d != "0" && d != "false" && d != "[]" {
			usage += p.paint(sDim, " (default "+d+")")
		}
		rows = append(rows, row{left, usage})
		width = max(width, len(left))
	}
	if len(rows) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.paint(sBold, "Flags"))
		for _, r := range rows {
			fmt.Fprintf(w, "  %s  %s\n", p.paint(sFG, fmt.Sprintf("%-*s", width, r.left)), r.right)
		}
	}
	if len(c.examples) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.paint(sBold, "Examples"))
		for _, e := range c.examples {
			cmd, comment, _ := strings.Cut(e, "#")
			fmt.Fprintf(w, "  %s", cmd)
			if comment != "" {
				fmt.Fprint(w, p.paint(sDim, "#"+comment))
			}
			fmt.Fprintln(w)
		}
	}
}

// errHelpShown means -h was handled; exit 0 without printing an error.
var errHelpShown = errors.New("help shown")

// usageError is a mistake in how a command was invoked.
type usageError struct {
	cmd string
	msg string
}

func (e *usageError) Error() string { return e.msg }

// hintError carries a suggestion printed under the error.
type hintError struct {
	err  error
	hint string
}

func (e *hintError) Error() string { return e.err.Error() }
func (e *hintError) Unwrap() error { return e.err }

func withHint(err error, hint string) error { return &hintError{err, hint} }

// newFlags creates a quiet FlagSet; parse() owns help and error output.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// friendlyError turns raw OS errors into plain language and returns a hint.
func friendlyError(err error) (msg, hint string) {
	msg = err.Error()
	var h *hintError
	if errors.As(err, &h) {
		hint = h.hint
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && msg == pathErr.Error() {
		switch {
		case errors.Is(pathErr.Err, fs.ErrNotExist):
			msg = fmt.Sprintf("%s: no such file or folder", pathErr.Path)
		case errors.Is(pathErr.Err, fs.ErrPermission):
			msg = fmt.Sprintf("%s: permission denied", pathErr.Path)
		}
	}
	if errors.Is(err, errWrongKey) && hint == "" {
		hint = "check the passphrase, or pass -i <key> if it was locked to a public key (see: lockbox info)"
	}
	return msg, hint
}

func printError(err error) {
	var ue *usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sBad, glyph.fail), ue.msg)
		hintf("run 'lockbox %s -h' for usage", ue.cmd)
		return
	}
	msg, hint := friendlyError(err)
	fmt.Fprintf(os.Stderr, "%s %s\n", pe.paint(sBad, glyph.fail), msg)
	if hint != "" {
		hintf("%s", hint)
	}
}

// suggest returns the closest command name to s, or "".
func suggest(s string) string {
	best, bestD := "", 3
	for _, c := range commands {
		if strings.HasPrefix(c.name, s) && len(s) >= 2 {
			return c.name
		}
		if d := editDistance(s, c.name); d < bestD {
			best, bestD = c.name, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
