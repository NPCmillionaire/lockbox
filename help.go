package main

// legit{biz} house style help screens (Research Noir palette, shared with
// doxxx). Colour is used only on a TTY with NO_COLOR unset; piped output and
// NO_COLOR stay plain. Layout adapts to terminal width and look.symbols=ascii.

import (
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Research Noir palette. Don't add colours outside this set.
const (
	cEmerald    = "16;185;129"  // #10b981
	cEmeraldDim = "5;150;105"   // #059669
	cFG         = "228;228;231" // zinc-200
	cMuted      = "161;161;170" // zinc-400
	cDim        = "113;113;122" // zinc-500
	cBorder     = "63;63;70"    // zinc-700
	cAmber      = "245;158;11"  // amber-500
)

const (
	brandTag  = "legit{biz} —research"
	brandURL  = "research.legitbiz.xyz"
	brandPlug = "we find it before they do."
	tagline   = "if it isn't sealed, it isn't yours."

	fullBannerWidth = 80
	specCardWidth   = 74
	maxHelpWidth    = 84
)

var wordmark = [6]string{
	"██╗      ██████╗  ██████╗██╗  ██╗██████╗  ██████╗ ██╗  ██╗",
	"██║     ██╔═══██╗██╔════╝██║ ██╔╝██╔══██╗██╔═══██╗╚██╗██╔╝",
	"██║     ██║   ██║██║     █████╔╝ ██████╔╝██║   ██║ ╚███╔╝ ",
	"██║     ██║   ██║██║     ██╔═██╗ ██╔══██╗██║   ██║ ██╔██╗ ",
	"███████╗╚██████╔╝╚██████╗██║  ██╗██████╔╝╚██████╔╝██╔╝ ██╗",
	"╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝",
}

// shareTransports must match the --via cases in cmdShare.
var shareTransports = []string{"litterbox", "local", "html", "url", "tailscale", "tor"}

// fieldTips: one is shown per help screen. Keep each accurate for this release.
var fieldTips = []string{
	"-r github:<user> encrypts to their GitHub SSH keys. no key swap.",
	"keygen --pq makes an ML-KEM-768 + X25519 post-quantum identity.",
	"ls and cat read inside a vault without extracting it to disk.",
	"open notes.lbx unlocks to a private temp folder, then re-locks changes on exit.",
	"add and rm update files inside a vault without extracting it to disk.",
	"verify checks every byte of a vault decrypts cleanly without writing to disk.",
	"--gitignore skips everything your .gitignore already skips.",
	"share --qr prints the link as a QR code for the phone across the room.",
	"local, tailscale and tor shares stop after 1 download by default.",
	"share --via html bakes the vault and a decryptor into one offline page.",
	"drive seal USB vaults a whole USB drive and can add an offline unlock kit.",
}

// quickExamples are shown at the bottom of the main help screen.
var quickExamples = []string{
	"lockbox lock secrets/ --gen --shred  # Diceware passphrase + verified shred",
	"lockbox ls secrets.lbx               # inspect contents in memory only",
	"lockbox share secrets/ --via local   # LAN QR code + browser decryptor",
	"lockbox fetch '<link>'               # download and unlock a share link",
}

// painter emits ANSI only when enabled. ui.go adds paint(); colour choice
// (NO_COLOR, look.color, TTY) lives in colorFor there.
type painter bool

// helpWidth is f's terminal width, or fullBannerWidth when it isn't one.
func helpWidth(f *os.File) int {
	if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
		return w
	}
	return fullBannerWidth
}

// printHelp follows the look.* settings: colour via colorFor, theme and
// accent via the s* styles, and symbols via glyph (all in ui.go).
func printHelp(f *os.File) {
	renderHelp(f, colorFor(f), helpWidth(f))
}

// boldStyle adds bold to an SGR style that may be empty (mono theme).
func boldStyle(style string) string {
	if style == "" {
		return "1"
	}
	return "1;" + style
}

// helpEntry is one row in the grouped command table.
type helpEntry struct {
	name    string
	args    string
	summary string
}

// inspectCommands are read-only / zero-disk inspection commands broken out of
// the "Vaults" group so the help screen scans faster.
var inspectCommands = map[string]bool{
	"ls":     true,
	"cat":    true,
	"info":   true,
	"verify": true,
	"status": true,
}

type helpGroup struct {
	title   string
	entries []helpEntry
}

func buildHelpGroups() []helpGroup {
	order := []string{"Vaults", "Inspect", "Sharing", "Keys & cleanup"}
	byGroup := map[string][]helpEntry{}
	extraOrder := []string{}

	add := func(g string, e helpEntry) {
		if _, exists := byGroup[g]; !exists {
			known := false
			for _, k := range order {
				if k == g {
					known = true
					break
				}
			}
			if !known && g != "App & config" {
				extraOrder = append(extraOrder, g)
			}
		}
		byGroup[g] = append(byGroup[g], e)
	}

	var appEntries []helpEntry
	for _, c := range commands {
		e := helpEntry{
			name:    c.name,
			args:    compactHelpArgs(c.args),
			summary: c.summary,
		}
		switch {
		case c.group == "":
			appEntries = append(appEntries, e)
		case c.group == "Vaults" && inspectCommands[c.name]:
			add("Inspect", e)
		default:
			add(c.group, e)
		}
	}

	// Put "ui" first in App & config, then config (and any others), then built-ins.
	sort.SliceStable(appEntries, func(i, j int) bool {
		if appEntries[i].name == "ui" {
			return true
		}
		if appEntries[j].name == "ui" {
			return false
		}
		return false
	})
	appEntries = append(appEntries,
		helpEntry{name: "help", args: "[command]", summary: "Show help for lockbox or a specific command"},
		helpEntry{name: "version", summary: "Print version and build commit"},
	)

	var groups []helpGroup
	for _, g := range append(order, extraOrder...) {
		if ents := byGroup[g]; len(ents) > 0 {
			groups = append(groups, helpGroup{title: g, entries: ents})
		}
	}
	groups = append(groups, helpGroup{title: "App & config", entries: appEntries})
	return groups
}

// compactHelpArgs keeps the overview command column crisp by replacing long
// pipe-separated subcommand lists like [list|get|set|unset|edit|path] with
// [subcmd], while preserving the full synopsis in `lockbox <cmd> -h`.
func compactHelpArgs(args string) string {
	if utf8.RuneCountInString(args) <= 18 {
		return args
	}
	parts := strings.Fields(args)
	for i, part := range parts {
		if strings.HasPrefix(part, "[") && strings.HasSuffix(part, "]") && strings.Contains(part, "|") && len(part) > 12 {
			parts[i] = "[subcmd]"
		}
	}
	return strings.Join(parts, " ")
}

func isASCIIHelp() bool {
	return glyph.rule == asciiGlyphs.rule
}

func ascText(s string) string {
	if !isASCIIHelp() {
		return s
	}
	s = strings.ReplaceAll(s, "…", "...")
	s = strings.ReplaceAll(s, "·", "-")
	s = strings.ReplaceAll(s, "—", "-")
	s = strings.ReplaceAll(s, "–", "-")
	return s
}

// styleWordmark tints the block face in sAccent and the drop-shadow in sAccDim
// (or sTrack in mono mode where sAccDim == sAccent).
func styleWordmark(p painter, line string) string {
	if !p {
		return line
	}
	face := boldStyle(sAccent)
	shadow := sAccDim
	if shadow == sAccent {
		shadow = sTrack
	}
	var out strings.Builder
	var run strings.Builder
	cur := ""
	flush := func() {
		if run.Len() == 0 {
			return
		}
		if cur == "" {
			out.WriteString(run.String())
		} else {
			out.WriteString(p.paint(cur, run.String()))
		}
		run.Reset()
	}
	for _, r := range line {
		next := ""
		switch r {
		case ' ':
			next = ""
		case '█':
			next = face
		default:
			next = shadow
		}
		if next != cur {
			flush()
			cur = next
		}
		run.WriteRune(r)
	}
	flush()
	return out.String()
}

func writeBanner(w io.Writer, p painter, width int) {
	g := glyph
	ascii := isASCIIHelp()
	ver := verLabel()

	fmt.Fprintln(w)
	if width >= fullBannerWidth && !ascii {
		if r := []rune(ver); len(r) > 17 {
			ver = string(r[:14]) + "..."
		}
		spec := [6]string{
			p.paint(sAccent, g.vault) + " " + p.paint(boldStyle(sFG), ver),
			p.paint(sTrack, strings.Repeat(g.rule, 19)),
			p.paint(sMuted, "age v1 · scrypt"),
			p.paint(sMuted, "X25519 / ML-KEM-768"),
			p.paint(sMuted, fmt.Sprintf("%d share transports", len(shareTransports))),
			p.paint(sAccDim, "{zero plaintext}"),
		}
		for i, line := range wordmark {
			fmt.Fprintf(w, " %s  %s\n", styleWordmark(p, line), spec[i])
		}
		fmt.Fprintln(w, p.paint(sMuted, " "+tagline))
		return
	}

	edge := func(s string) string { return p.paint(sTrack, s) }
	mark := p.paint(sAccent, g.bullet)
	if r := []rune(ver); len(r) > 16 {
		ver = string(r[:13]) + "..."
	}
	const inner = 30
	verPad := max(1, 17-utf8.RuneCountInString(ver))
	card := [5]string{
		edge(" " + g.boxTL + strings.Repeat(g.boxH, inner) + g.boxTR),
		edge(" "+g.boxV) + "  " + p.paint(boldStyle(sAccent), pad(g.sel+"LOCKBOX", 8)) +
			strings.Repeat(" ", verPad) + p.paint(sDim, ver) + "   " + edge(g.boxV),
		edge(" "+g.boxV) + "  " + p.paint(sTrack, strings.Repeat(g.fill, 26)) + "  " + edge(g.boxV),
		edge(" "+g.boxV) + "  " + p.paint(boldStyle(sFG), "SEALED ") + mark +
			p.paint(boldStyle(sFG), "  BURNED ") + mark + p.paint(boldStyle(sFG), "  SHIPPED") + " " + edge(g.boxV),
		edge(" " + g.boxBL + strings.Repeat(g.boxH, inner) + g.boxBR),
	}
	side := [5]string{
		"",
		p.paint(sMuted, ascText("age v1 · X25519 / ML-KEM-768 · scrypt")),
		p.paint(sMuted, ascText(fmt.Sprintf("%d transports · one-time keys · shred", len(shareTransports)))),
		p.paint(sAccDim, "{zero accounts} {zero plaintext}"),
		"",
	}
	for i, line := range card {
		if width >= specCardWidth && side[i] != "" {
			line += "   " + side[i]
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w, p.paint(sMuted, " "+ascText(tagline)))
}

func writeSection(w io.Writer, p painter, width int, title string) {
	label := strings.ToUpper(title)
	if !p {
		fmt.Fprintf(w, "\n %s\n", label)
		return
	}
	g := glyph
	capW := min(max(width-1, 40), maxHelpWidth)
	// " " + g.sel + " " + label + " " + rule...
	prefixLen := 1 + utf8.RuneCountInString(g.sel) + 1 + utf8.RuneCountInString(label) + 1
	ruleLen := max(0, capW-prefixLen)
	line := " " + p.paint(sAccent, g.sel) + " " + p.paint(boldStyle(sFG), label)
	if ruleLen > 0 {
		line += " " + p.paint(sTrack, strings.Repeat(g.rule, ruleLen))
	}
	fmt.Fprintf(w, "\n%s\n", line)
}

func renderHelp(w io.Writer, p painter, width int) {
	if width <= 0 {
		width = fullBannerWidth
	}
	g := glyph
	capW := min(width, maxHelpWidth)

	writeBanner(w, p, width)

	// Usage block right under the banner.
	fmt.Fprintln(w)
	if width >= 64 {
		fmt.Fprintf(w, "  %s  %s  %s\n",
			p.paint(sDim, "usage"),
			p.paint(boldStyle(sAccent), pad("lockbox", 32)),
			p.paint(sMuted, "Open the interactive app"))
		fmt.Fprintf(w, "  %s  %s %s  %s\n",
			"     ",
			p.paint(boldStyle(sAccent), "lockbox"),
			p.paint(sFG, pad("<command> [args] [flags]", 24)),
			p.paint(sMuted, "Run a command directly"))
	} else {
		fmt.Fprintf(w, "  %s  %s %s\n",
			p.paint(sDim, "usage"),
			p.paint(boldStyle(sAccent), "lockbox"),
			p.paint(sDim, "(interactive app)"))
		fmt.Fprintf(w, "         %s %s\n",
			p.paint(boldStyle(sAccent), "lockbox"),
			p.paint(sFG, "<command> [args] [flags]"))
	}

	// Grouped commands, built dynamically from the registered command table.
	groups := buildHelpGroups()
	colW := 0
	for _, grp := range groups {
		for _, e := range grp.entries {
			n := utf8.RuneCountInString(e.name)
			if e.args != "" {
				n += 1 + utf8.RuneCountInString(e.args)
			}
			colW = max(colW, n)
		}
	}
	colW = min(colW, 25)

	stacked := width < 60
	for _, grp := range groups {
		writeSection(w, p, width, grp.title)
		for _, e := range grp.entries {
			leftPlain := e.name
			leftStyled := p.paint(boldStyle(sAccent), e.name)
			if e.args != "" {
				leftPlain += " " + e.args
				leftStyled += " " + p.paint(sDim, e.args)
			}
			summary := ascText(e.summary)
			if stacked {
				fmt.Fprintf(w, "  %s\n", leftStyled)
				for _, line := range wrapWords(summary, max(width-4, 24)) {
					fmt.Fprintf(w, "    %s\n", p.paint(sFG, line))
				}
				continue
			}
			plainLen := utf8.RuneCountInString(leftPlain)
			padN := max(2, colW-plainLen+2)
			descCol := 2 + plainLen + padN
			descW := max(capW-descCol, 24)
			lines := wrapWords(summary, descW)
			if len(lines) == 0 {
				fmt.Fprintf(w, "  %s\n", leftStyled)
				continue
			}
			fmt.Fprintf(w, "  %s%s%s\n", leftStyled, strings.Repeat(" ", padN), p.paint(sFG, lines[0]))
			indent := strings.Repeat(" ", descCol)
			for _, line := range lines[1:] {
				fmt.Fprintf(w, "%s%s\n", indent, p.paint(sFG, line))
			}
		}
	}

	// Quick examples.
	writeSection(w, p, width, "Examples")
	for _, ex := range quickExamples {
		writeExampleLine(w, p, width, ascText(ex))
	}

	// More help pointer + brand + rotating tip.
	fmt.Fprintln(w)
	if width >= 74 {
		fmt.Fprintf(w, "  %s  %s %s %s %s %s\n",
			p.paint(sDim, "more"),
			p.paint(boldStyle(sAccent), "lockbox <command> -h"),
			p.paint(sDim, "for flags & examples"),
			p.paint(sTrack, ascText("·")),
			p.paint(boldStyle(sAccent), "lockbox config"),
			p.paint(sDim, "for defaults"))
	} else {
		fmt.Fprintf(w, "  %s  %s %s\n",
			p.paint(sDim, "more"),
			p.paint(boldStyle(sAccent), "lockbox <command> -h"),
			p.paint(sDim, "for flags & examples"))
	}
	fmt.Fprintln(w)

	bar := p.paint(sAccent, g.boxV+" ")
	fmt.Fprintf(w, " %s%s   %s\n", bar, p.paint(boldStyle(sFG), ascText(brandTag)), p.paint("4;"+sAccent, brandURL))
	fmt.Fprintf(w, " %s%s\n", bar, p.paint(sMuted, ascText(brandPlug)))

	tipPrefix := "tip " + g.step + " "
	tipPrefixW := 1 + utf8.RuneCountInString(tipPrefix)
	tipText := ascText(fieldTips[rand.IntN(len(fieldTips))])
	tipLines := wrapWords(tipText, max(capW-tipPrefixW, 24))
	if len(tipLines) > 0 {
		fmt.Fprintf(w, " %s%s\n", p.paint(boldStyle(sAccent), tipPrefix), p.paint(sDim, tipLines[0]))
		tipIndent := strings.Repeat(" ", tipPrefixW)
		for _, line := range tipLines[1:] {
			fmt.Fprintf(w, "%s%s\n", tipIndent, p.paint(sDim, line))
		}
	}
	fmt.Fprintln(w)
}

// renderCommandHelp renders `lockbox <command> -h` in the same Research Noir
// house style as the main help screen.
func renderCommandHelp(w io.Writer, p painter, width int, c *command, fs *flag.FlagSet) {
	if width <= 0 {
		width = fullBannerWidth
	}
	g := glyph
	capW := min(width, maxHelpWidth)

	// Header: ▌ lockbox <name> — <summary>
	fmt.Fprintln(w)
	titlePlain := "lockbox " + c.name
	titleStyled := p.paint(sMuted, "lockbox ") + p.paint(boldStyle(sAccent), c.name)
	sepPlain := ascText("  —  ")
	summary := ascText(c.summary)
	headerPlainLen := 1 + utf8.RuneCountInString(g.sel) + 1 + utf8.RuneCountInString(titlePlain) + utf8.RuneCountInString(sepPlain) + utf8.RuneCountInString(summary)
	if headerPlainLen <= capW {
		fmt.Fprintf(w, " %s %s%s%s\n",
			p.paint(sAccent, g.sel),
			titleStyled,
			p.paint(sTrack, sepPlain),
			p.paint(sFG, summary))
	} else {
		fmt.Fprintf(w, " %s %s\n", p.paint(sAccent, g.sel), titleStyled)
		for _, line := range wrapWords(summary, max(capW-3, 24)) {
			fmt.Fprintf(w, "   %s\n", p.paint(sFG, line))
		}
	}

	var all []*flag.Flag
	if fs != nil {
		fs.VisitAll(func(f *flag.Flag) { all = append(all, f) })
	}
	sort.Slice(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })

	// Usage
	writeSection(w, p, width, "Usage")
	usage := "  " + p.paint(sMuted, "lockbox") + " " + p.paint(boldStyle(sAccent), c.name)
	if c.args != "" {
		usage += " " + p.paint(sFG, ascText(c.args))
	}
	if len(all) > 0 {
		usage += " " + p.paint(sDim, "[flags]")
	}
	fmt.Fprintln(w, usage)

	// Flags
	if len(all) > 0 {
		type flagRow struct {
			flagPart string
			argPart  string
			plainLen int
			usage    string
			defVal   string
		}
		rows := make([]flagRow, 0, len(all))
		leftW := 0
		for _, f := range all {
			argName, u := flag.UnquoteUsage(f)
			flagPart := "--" + f.Name
			if len(f.Name) == 1 {
				flagPart = "-" + f.Name
			}
			argPart := ""
			if argName != "" {
				argPart = " <" + argName + ">"
			}
			n := utf8.RuneCountInString(flagPart) + utf8.RuneCountInString(argPart)
			leftW = max(leftW, n)
			def := ""
			if d := f.DefValue; d != "" && d != "0" && d != "false" && d != "[]" {
				def = d
			}
			rows = append(rows, flagRow{
				flagPart: flagPart,
				argPart:  argPart,
				plainLen: n,
				usage:    ascText(u),
				defVal:   ascText(def),
			})
		}

		writeSection(w, p, width, "Flags")
		stacked := width < 60
		for _, r := range rows {
			leftStyled := p.paint(boldStyle(sAccent), r.flagPart) + p.paint(sMuted, r.argPart)
			toks := flagUsageTokens(r.usage, r.defVal)
			if stacked {
				fmt.Fprintf(w, "  %s\n", leftStyled)
				for _, line := range wrapTokens(p, toks, max(width-4, 24)) {
					fmt.Fprintf(w, "    %s\n", line)
				}
				continue
			}
			padN := max(2, leftW-r.plainLen+2)
			descCol := 2 + r.plainLen + padN
			lines := wrapTokens(p, toks, max(capW-descCol, 24))
			if len(lines) == 0 {
				fmt.Fprintf(w, "  %s\n", leftStyled)
				continue
			}
			fmt.Fprintf(w, "  %s%s%s\n", leftStyled, strings.Repeat(" ", padN), lines[0])
			indent := strings.Repeat(" ", descCol)
			for _, line := range lines[1:] {
				fmt.Fprintf(w, "%s%s\n", indent, line)
			}
		}
	}

	// Examples
	if len(c.examples) > 0 {
		writeSection(w, p, width, "Examples")
		for _, ex := range c.examples {
			writeExampleLine(w, p, width, ascText(ex))
		}
	}

	fmt.Fprintf(w, "\n  %s\n\n", p.paint(sDim, "Run 'lockbox help' for all commands."))
}

// writeExampleLine prints one example with subtle syntax tinting and an inline
// comment (dropping or wrapping the comment gracefully on narrow screens).
func writeExampleLine(w io.Writer, p painter, width int, raw string) {
	g := glyph
	prefix := "  " + p.paint(sAccDim, g.step) + " "
	cmdPart, comment, hasComment := strings.Cut(raw, "#")
	cmdTrim := strings.TrimRight(cmdPart, " ")
	styledCmd := styleExampleCmd(p, cmdTrim)

	if !hasComment {
		fmt.Fprintf(w, "%s%s\n", prefix, styledCmd)
		return
	}

	commentText := "#" + comment
	// Preserve original spacing between command and comment when it fits.
	gapLen := max(2, utf8.RuneCountInString(cmdPart)-utf8.RuneCountInString(cmdTrim))
	totalLen := 4 + utf8.RuneCountInString(cmdTrim) + gapLen + utf8.RuneCountInString(commentText)
	if totalLen <= max(width, 40) {
		fmt.Fprintf(w, "%s%s%s%s\n", prefix, styledCmd, strings.Repeat(" ", gapLen), p.paint(sDim, commentText))
		return
	}
	// Try tightening the gap to 2 spaces before falling back to a second line.
	if 4+utf8.RuneCountInString(cmdTrim)+2+utf8.RuneCountInString(commentText) <= max(width, 40) {
		fmt.Fprintf(w, "%s%s  %s\n", prefix, styledCmd, p.paint(sDim, commentText))
		return
	}
	fmt.Fprintf(w, "%s%s\n", prefix, styledCmd)
	fmt.Fprintf(w, "    %s\n", p.paint(sDim, commentText))
}

func styleExampleCmd(p painter, cmd string) string {
	if !p {
		return cmd
	}
	rest, ok := strings.CutPrefix(cmd, "lockbox ")
	if !ok {
		return p.paint(sFG, cmd)
	}
	sub, tail, hasTail := strings.Cut(rest, " ")
	out := p.paint(sMuted, "lockbox ") + p.paint(boldStyle(sAccent), sub)
	if hasTail {
		out += " " + p.paint(sFG, tail)
	}
	return out
}

type styledTok struct {
	text  string
	style string
}

// flagUsageTokens splits a flag description into word tokens, dimming trailing
// "(repeatable)" and "(default ...)" annotations as atomic units.
func flagUsageTokens(usage, defVal string) []styledTok {
	repeatable := false
	if strings.HasSuffix(usage, " (repeatable)") {
		usage = strings.TrimSuffix(usage, " (repeatable)")
		repeatable = true
	}
	var toks []styledTok
	for _, word := range strings.Fields(usage) {
		toks = append(toks, styledTok{text: word, style: sFG})
	}
	if repeatable {
		toks = append(toks, styledTok{text: "(repeatable)", style: sDim})
	}
	if defVal != "" {
		toks = append(toks, styledTok{text: "(default " + defVal + ")", style: sDim})
	}
	return toks
}

func wrapTokens(p painter, toks []styledTok, maxW int) []string {
	if len(toks) == 0 {
		return nil
	}
	var lines []string
	var cur []styledTok
	curLen := 0
	flush := func() {
		if len(cur) == 0 {
			return
		}
		var b strings.Builder
		for i, t := range cur {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(p.paint(t.style, t.text))
		}
		lines = append(lines, b.String())
		cur = cur[:0]
		curLen = 0
	}
	for _, t := range toks {
		tw := utf8.RuneCountInString(t.text)
		if curLen > 0 && maxW > 0 && curLen+1+tw > maxW {
			flush()
		}
		if curLen > 0 {
			curLen++
		}
		cur = append(cur, t)
		curLen += tw
	}
	flush()
	return lines
}

// wrapWords wraps plain text at word boundaries to at most maxW runes per line.
func wrapWords(s string, maxW int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	if maxW <= 0 {
		return []string{strings.Join(words, " ")}
	}
	var lines []string
	cur := words[0]
	curLen := utf8.RuneCountInString(cur)
	for _, w := range words[1:] {
		wl := utf8.RuneCountInString(w)
		if curLen+1+wl > maxW {
			lines = append(lines, cur)
			cur = w
			curLen = wl
		} else {
			cur += " " + w
			curLen += 1 + wl
		}
	}
	lines = append(lines, cur)
	return lines
}

func verLabel() string {
	if version == "dev" {
		return "dev"
	}
	return "v" + strings.TrimPrefix(version, "v")
}

// pad right-pads to n runes (lengths are measured before colouring).
func pad(s string, n int) string {
	if l := len([]rune(s)); l < n {
		return s + strings.Repeat(" ", n-l)
	}
	return s
}
