package main

// The interactive app: a small screen stack drawn on a raw-mode terminal with
// golang.org/x/term only (no TUI framework, keeping the dependency list short).

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// ---- keys ----

type keyKind int

const (
	kRune keyKind = iota
	kEnter
	kEsc
	kUp
	kDown
	kLeft
	kRight
	kBackspace
	kDelete
	kTab
	kShiftTab
	kHome
	kEnd
	kPgUp
	kPgDn
	kCtrlC
	kCtrlU
)

type keyEv struct {
	k keyKind
	r rune
}

func parseKeys(b []byte) []keyEv {
	var out []keyEv
	add := func(k keyKind) { out = append(out, keyEv{k: k}) }
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == 0x1b:
			if i+1 < len(b) && (b[i+1] == '[' || b[i+1] == 'O') {
				j := i + 2
				for j < len(b) && (b[j] < 0x40 || b[j] > 0x7e) {
					j++
				}
				if j >= len(b) {
					return out
				}
				params, final := string(b[i+2:j]), b[j]
				i = j + 1
				switch final {
				case 'A':
					add(kUp)
				case 'B':
					add(kDown)
				case 'C':
					add(kRight)
				case 'D':
					add(kLeft)
				case 'H':
					add(kHome)
				case 'F':
					add(kEnd)
				case 'Z':
					add(kShiftTab)
				case '~':
					switch params {
					case "1", "7":
						add(kHome)
					case "4", "8":
						add(kEnd)
					case "3":
						add(kDelete)
					case "5":
						add(kPgUp)
					case "6":
						add(kPgDn)
					}
				}
				continue
			}
			add(kEsc)
			i++
		case c == '\r' || c == '\n':
			add(kEnter)
			if c == '\r' && i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			i++
		case c == 0x7f || c == 0x08:
			add(kBackspace)
			i++
		case c == '\t':
			add(kTab)
			i++
		case c == 0x03:
			add(kCtrlC)
			i++
		case c == 0x15:
			add(kCtrlU)
			i++
		case c == 0x0e:
			add(kDown)
			i++
		case c == 0x10:
			add(kUp)
			i++
		case c < 0x20:
			i++
		default:
			r, n := utf8.DecodeRune(b[i:])
			if r != utf8.RuneError {
				out = append(out, keyEv{k: kRune, r: r})
			}
			i += n
		}
	}
	return out
}

// ---- styling helpers for the TUI (stdout) ----

var tp painter

func accent(s string) string  { return tp.paint(sAccent, s) }
func accentB(s string) string { return tp.paint(sAccent+";1", s) }
func accDim(s string) string  { return tp.paint(sAccDim, s) }
func fg(s string) string      { return tp.paint(sFG, s) }
func fgB(s string) string     { return tp.paint(sFG+";1", s) }
func muted(s string) string   { return tp.paint(sMuted, s) }
func dim(s string) string     { return tp.paint(sDim, s) }
func warn(s string) string    { return tp.paint(sWarn, s) }
func warnB(s string) string   { return tp.paint(sBad, s) }
func track(s string) string   { return tp.paint(sTrack, s) }

// padRight pads s (which may contain ANSI) to n visible columns.
func padRight(s string, n int) string {
	if l := visibleLen(s); l < n {
		return s + strings.Repeat(" ", n-l)
	}
	return s
}

// clip truncates plain text to n runes with an ellipsis.
func clip(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}

// clipLeft keeps the end of s (useful for long paths).
func clipLeft(s string, n int) string {
	r := []rune(s)
	if len(r) <= n || n <= 1 {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}

// clipANSI truncates a styled line to w visible columns.
func clipANSI(s string, w int) string {
	if visibleLen(s) <= w {
		return s
	}
	var b strings.Builder
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			b.WriteRune(r)
			if r >= '@' && r <= '~' && r != '[' {
				esc = false
			}
		case r == '\x1b':
			esc = true
			b.WriteRune(r)
		default:
			if n >= w {
				continue
			}
			b.WriteRune(r)
			n++
		}
	}
	b.WriteString("\x1b[0m")
	return b.String()
}

func box(lines []string, width int, style func(string) string) []string {
	out := []string{style(glyph.boxTL + strings.Repeat(glyph.boxH, width-2) + glyph.boxTR)}
	for _, l := range lines {
		out = append(out, style(glyph.boxV)+" "+padRight(clipANSI(l, width-4), width-4)+" "+style(glyph.boxV))
	}
	return append(out, style(glyph.boxBL+strings.Repeat(glyph.boxH, width-2)+glyph.boxBR))
}

// ---- screens ----

type screen interface {
	crumb() string
	view(a *app, w, h int) []string
	help() string
	key(a *app, k keyEv)
}

type app struct {
	stack   []screen
	events  chan func()
	w, h    int
	frame   int
	quit    bool
	cwd     string
	flash   string
	flashT  time.Time
	osc     string // pending clipboard escape, written after the next frame
	unclip  func() // clears a copied secret; run on timer or at exit
	clipGen int
}

// copySecret copies b to the clipboard (natively when possible, else via
// OSC 52) and clears it again after 30 seconds or when the app exits.
func (a *app) copySecret(b []byte) {
	val := append([]byte(nil), b...)
	if a.unclip != nil {
		a.unclip()
	}
	if err := clipboardWrite(val); err == nil {
		a.unclip = func() { clipboardClearIf(val); clear(val); a.unclip = nil }
	} else {
		a.osc = "\x1b]52;c;" + base64.StdEncoding.EncodeToString(val) + "\x07"
		a.unclip = func() { a.osc = "\x1b]52;c;\x07"; clear(val); a.unclip = nil }
	}
	a.say("Copied; the clipboard clears in 30 seconds")
	a.clipGen++
	gen := a.clipGen
	time.AfterFunc(30*time.Second, func() {
		a.post(func() {
			if a.unclip != nil && a.clipGen == gen {
				a.unclip()
			}
		})
	})
}

// copyText puts s on the system clipboard using OSC 52 (supported by most
// modern terminals and tmux with set-clipboard on).
func (a *app) copyText(s string) {
	a.osc = "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(s)) + "\x07"
	a.say("Copied to clipboard (if your terminal allows it)")
}

// wrapHard splits plain text into lines of at most w runes.
func wrapHard(s string, w int) []string {
	r := []rune(s)
	if w <= 0 {
		return []string{s}
	}
	var out []string
	for len(r) > w {
		out = append(out, string(r[:w]))
		r = r[w:]
	}
	return append(out, string(r))
}

func (a *app) top() screen      { return a.stack[len(a.stack)-1] }
func (a *app) push(s screen)    { a.stack = append(a.stack, s) }
func (a *app) replace(s screen) { a.stack[len(a.stack)-1] = s }
func (a *app) pop() {
	if len(a.stack) > 1 {
		a.stack = a.stack[:len(a.stack)-1]
	}
}
func (a *app) home() { a.stack = a.stack[:1] }

// post runs f on the UI goroutine.
func (a *app) post(f func()) { a.events <- f }

func (a *app) say(msg string) { a.flash, a.flashT = msg, time.Now() }

func (a *app) spinner() string { return spinnerFrames[a.frame%len(spinnerFrames)] }

const maxContentWidth = 92

func (a *app) render() string {
	w, h := a.w, a.h
	if w < 44 || h < 14 {
		return "\x1b[H\x1b[2J" + "terminal too small for lockbox; make it bigger or press q"
	}
	inner := min(w-4, maxContentWidth)
	var lines []string
	top := a.top()

	if len(a.stack) > 1 {
		var crumbs []string
		for _, s := range a.stack[1:] {
			if c := s.crumb(); c != "" && (len(crumbs) == 0 || crumbs[len(crumbs)-1] != c) {
				crumbs = append(crumbs, c)
			}
		}
		left := accentB(glyph.sel + "lockbox")
		if len(crumbs) > 0 {
			left += dim("  "+glyph.step+"  ") + strings.Join(func() []string {
				out := make([]string, len(crumbs))
				for i, c := range crumbs {
					if i == len(crumbs)-1 {
						out[i] = fgB(c)
					} else {
						out[i] = muted(c)
					}
				}
				return out
			}(), dim("  "+glyph.step+"  "))
		}
		right := dim(verLabel())
		gap := inner - visibleLen(left) - visibleLen(right)
		lines = append(lines, "", left+strings.Repeat(" ", max(gap, 1))+right, track(strings.Repeat(glyph.rule, inner)), "")
	} else {
		lines = append(lines, "")
	}

	footer := top.help()
	if a.flash != "" && time.Since(a.flashT) < 3*time.Second {
		footer = warn(a.flash)
	}
	bodyH := h - len(lines) - 2
	body := top.view(a, inner, bodyH)
	if len(body) > bodyH {
		body = body[:bodyH]
	}
	lines = append(lines, body...)
	for len(lines) < h-1 {
		lines = append(lines, "")
	}
	lines = append(lines, footer)

	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, l := range lines {
		b.WriteString("  ")
		b.WriteString(clipANSI(l, w-3))
		b.WriteString("\x1b[K")
		if i < len(lines)-1 {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\x1b[J")
	return b.String()
}

// keyHelp formats "key action" pairs for the footer.
func keyHelp(pairs ...string) string {
	var parts []string
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, muted(pairs[i])+" "+dim(pairs[i+1]))
	}
	return strings.Join(parts, dim("  ·  "))
}

// ---- main loop ----

func runTUI() (err error) {
	in, out := os.Stdin, os.Stdout
	fd := int(in.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(out.Fd())) {
		return errors.New("the interactive app needs a terminal; see 'lockbox help' for commands")
	}
	tp = colorFor(out)
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(out, 64<<10)
	restore := func() {
		w.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
		w.Flush()
		term.Restore(fd, old)
	}
	defer func() {
		if r := recover(); r != nil {
			restore()
			fmt.Fprintf(os.Stderr, "lockbox crashed: %v\n%s", r, debug.Stack())
			os.Exit(1)
		}
	}()
	defer restore()
	w.WriteString("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J")
	w.Flush()

	savedNotices, savedPrompt := notices, sshPassPrompt
	notices = io.Discard
	defer func() { notices, sshPassPrompt = savedNotices, savedPrompt }()

	a := &app{events: make(chan func(), 64)}
	a.cwd, _ = os.Getwd()
	tuiBase = a.cwd
	defer func() { tuiBase = "" }()
	a.w, a.h, _ = term.GetSize(int(out.Fd()))
	a.push(newHome(a))
	if len(cfg.warnings) > 0 {
		a.say("config " + cfg.warnings[0] + " (Settings or lockbox config edit)")
	}
	sshPassPrompt = a.askSecretFromWorker

	keys := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if err != nil {
				close(keys)
				return
			}
			b := make([]byte, n)
			copy(b, buf[:n])
			keys <- b
		}
	}()

	tick := time.NewTicker(90 * time.Millisecond)
	defer tick.Stop()
	defer func() {
		if a.unclip != nil {
			a.unclip()
			if a.osc != "" {
				w.WriteString(a.osc)
				w.Flush()
			}
		}
	}()
	last := ""
	for !a.quit {
		if frame := a.render(); frame != last {
			w.WriteString(frame)
			w.Flush()
			last = frame
		}
		if a.osc != "" {
			w.WriteString(a.osc)
			w.Flush()
			a.osc = ""
		}
		select {
		case b, ok := <-keys:
			if !ok {
				return nil
			}
			for _, k := range parseKeys(b) {
				a.handle(k)
				if a.quit {
					break
				}
			}
		case f := <-a.events:
			f()
		case <-tick.C:
			a.frame++
			if nw, nh, err := term.GetSize(int(out.Fd())); err == nil {
				a.w, a.h = nw, nh
			}
		}
	}
	return nil
}

func (a *app) handle(k keyEv) {
	if a.w < 44 || a.h < 14 {
		if k.k == kCtrlC || (k.k == kRune && k.r == 'q') {
			a.quit = true
		}
		return
	}
	if k.k == kCtrlC {
		switch s := a.top().(type) {
		case *taskScreen:
			s.key(a, keyEv{k: kEsc})
			return
		case *sessionScreen:
			a.say("Press enter to save and re-lock, or d twice to discard; then quit.")
			return
		}
		a.quit = true
		return
	}
	a.top().key(a, k)
}

// askSecretFromWorker lets a background task ask for a passphrase (e.g. for
// an encrypted SSH key) and blocks until the user answers or cancels.
func (a *app) askSecretFromWorker(keyPath string) ([]byte, error) {
	ch := make(chan []byte, 1)
	a.post(func() {
		in := &inputScreen{
			name:   "Key passphrase",
			intro:  []string{fg("This SSH key is protected by a passphrase."), dim(cleanText(keyPath))},
			label:  "Passphrase",
			masked: true,
		}
		in.submit = func(v string) error {
			a.pop()
			ch <- []byte(v)
			return nil
		}
		in.onEsc = func() { ch <- nil }
		a.push(in)
	})
	v := <-ch
	if v == nil {
		return nil, errors.New("cancelled")
	}
	return v, nil
}

// ---- menu ----

type menuItem struct {
	hot    rune
	title  string
	desc   string
	danger bool
	run    func()
}

type menuScreen struct {
	name  string
	intro []string
	items []menuItem
	sel   int
	root  bool
}

func (m *menuScreen) crumb() string { return m.name }

func (m *menuScreen) help() string {
	if m.root {
		return keyHelp("↑↓", "move", "enter", "open", "q", "quit")
	}
	return keyHelp("↑↓", "move", "enter", "choose", "esc", "back")
}

func (m *menuScreen) view(a *app, w, h int) []string {
	var out []string
	out = append(out, m.intro...)
	if len(m.intro) > 0 {
		out = append(out, "")
	}
	titleW := 0
	for _, it := range m.items {
		titleW = max(titleW, utf8.RuneCountInString(it.title))
	}
	for i, it := range m.items {
		hot := " "
		if it.hot != 0 {
			hot = string(it.hot)
		}
		title := padRight(it.title, titleW+3)
		desc := clip(it.desc, w-titleW-9)
		it.desc = desc
		var line string
		switch {
		case i == m.sel && it.danger:
			line = warnB(glyph.sel+" ") + accDim(hot) + "  " + warnB(title) + fg(it.desc)
		case i == m.sel:
			line = accentB(glyph.sel+" ") + accDim(hot) + "  " + fgB(title) + fg(it.desc)
		case it.danger:
			line = "  " + dim(hot) + "  " + warn(title) + dim(it.desc)
		default:
			line = "  " + dim(hot) + "  " + muted(title) + dim(it.desc)
		}
		out = append(out, line)
	}
	return out
}

func (m *menuScreen) key(a *app, k keyEv) {
	switch k.k {
	case kUp:
		m.sel = (m.sel - 1 + len(m.items)) % len(m.items)
	case kDown, kTab:
		m.sel = (m.sel + 1) % len(m.items)
	case kHome:
		m.sel = 0
	case kEnd:
		m.sel = len(m.items) - 1
	case kEnter:
		m.items[m.sel].run()
	case kEsc:
		if !m.root {
			a.pop()
		}
	case kRune:
		if m.root && k.r == 'q' {
			a.quit = true
			return
		}
		for i, it := range m.items {
			if it.hot == k.r {
				m.sel = i
				it.run()
				return
			}
		}
	}
}

// homeScreen is the root menu with the wordmark.
type homeScreen struct{ menuScreen }

func (hs *homeScreen) view(a *app, w, h int) []string {
	var out []string
	if w >= 62 && h >= 24 && glyph.sel == unicodeGlyphs.sel {
		for i, l := range wordmark {
			if i == len(wordmark)-1 {
				out = append(out, accDim(l))
			} else {
				out = append(out, accentB(l))
			}
		}
		out = append(out, muted(tagline)+"  "+dim(verLabel()), "")
	} else {
		out = append(out, accentB(glyph.sel+"lockbox")+"  "+dim(verLabel()), muted(tagline), "")
	}
	out = append(out, hs.menuScreen.view(a, w, h)...)
	out = append(out, "", dim("Vaults are standard age files: age -d vault.lbx | tar xz"))
	return out
}

// ---- text input ----

type inputScreen struct {
	name        string
	intro       []string
	label       string
	placeholder string
	masked      bool
	meter       bool
	value       []rune
	err         string
	note        []string
	busy        string // non-empty while an async check runs
	submit      func(string) error
	onEsc       func()
	extraHelp   []string
	extraKey    func(a *app, k keyEv) bool
}

func (in *inputScreen) crumb() string { return in.name }

func (in *inputScreen) help() string {
	if in.busy != "" {
		return keyHelp("", "please wait…")
	}
	pairs := []string{"enter", "continue"}
	pairs = append(pairs, in.extraHelp...)
	pairs = append(pairs, "esc", "back")
	return keyHelp(pairs...)
}

func (in *inputScreen) view(a *app, w, h int) []string {
	out := append([]string{}, in.intro...)
	if len(in.intro) > 0 {
		out = append(out, "")
	}
	bw := min(w, 72)
	out = append(out, muted(in.label))
	text := string(in.value)
	if in.masked {
		text = strings.Repeat(glyph.mask, len(in.value))
	}
	var content string
	switch {
	case in.busy != "":
		content = accent(a.spinner()) + " " + muted(in.busy)
	case text == "" && in.placeholder != "":
		content = accent(glyph.cursor) + dim(in.placeholder)
	default:
		content = fg(clipLeft(text, bw-6)) + accent(glyph.cursor)
	}
	border := accent
	if in.err != "" {
		border = warn
	}
	out = append(out, box([]string{content}, bw, border)...)
	if in.meter {
		out = append(out, strengthLine(string(in.value), bw))
	}
	if in.err != "" {
		out = append(out, warn(glyph.fail+" "+in.err))
	}
	if len(in.note) > 0 {
		out = append(out, "")
		out = append(out, in.note...)
	}
	return out
}

func (in *inputScreen) key(a *app, k keyEv) {
	if in.busy != "" {
		return
	}
	if in.extraKey != nil && in.extraKey(a, k) {
		return
	}
	switch k.k {
	case kRune:
		in.value = append(in.value, k.r)
		in.err = ""
	case kBackspace:
		if len(in.value) > 0 {
			in.value = in.value[:len(in.value)-1]
		}
		in.err = ""
	case kCtrlU:
		in.value = nil
		in.err = ""
	case kEnter:
		if in.submit != nil {
			if err := in.submit(string(in.value)); err != nil {
				in.err = err.Error()
			}
		}
	case kEsc:
		a.pop()
		if in.onEsc != nil {
			in.onEsc()
		}
	}
}

// strengthLine estimates passphrase entropy and renders a small meter.
func strengthLine(p string, w int) string {
	if p == "" {
		return dim("strength  ") + renderBarTUI(20, 0, dim)
	}
	bits := estimateBits(p)
	label, style := "weak", warn
	switch {
	case bits >= 80:
		label, style = "strong", accent
	case bits >= 60:
		label, style = "good", accent
	case bits >= 40:
		label, style = "fair", warn
	}
	frac := min(1, bits/100)
	return dim("strength  ") + renderBarTUI(20, frac, style) + "  " + style(label) + dim(fmt.Sprintf(" · ~%.0f bits", bits))
}

func renderBarTUI(width int, frac float64, style func(string) string) string {
	filled := int(frac * float64(width))
	return style(strings.Repeat(glyph.fill, filled)) + track(strings.Repeat(glyph.fill, width-filled))
}

func estimateBits(p string) float64 {
	// Diceware-style: several words joined by separators.
	if parts := strings.FieldsFunc(p, func(r rune) bool { return r == '-' || r == ' ' || r == '.' || r == '_' }); len(parts) >= 4 {
		allAlpha := true
		for _, w := range parts {
			for _, r := range w {
				if r < 'a' || r > 'z' {
					allAlpha = false
				}
			}
		}
		if allAlpha {
			return float64(len(parts)) * 11
		}
	}
	var lower, upper, digit, other bool
	seen := map[rune]bool{}
	for _, r := range p {
		seen[r] = true
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	pool := 0
	for _, c := range []struct {
		on bool
		n  int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {other, 33}} {
		if c.on {
			pool += c.n
		}
	}
	n := float64(utf8.RuneCountInString(p))
	// Penalise repetition: count distinct characters more than length.
	eff := min(n, float64(len(seen))*1.5)
	return eff * log2(float64(pool))
}

func log2(x float64) float64 {
	if x <= 1 {
		return 0
	}
	n := 0.0
	for x >= 2 {
		x /= 2
		n++
	}
	return n + (x - 1) // close enough for a meter
}

// ---- secret reveal ----

type secretScreen struct {
	name  string
	title string
	gen   func() string
	value string
	next  func(string)
}

func (s *secretScreen) crumb() string { return s.name }
func (s *secretScreen) help() string {
	return keyHelp("enter", "I've saved it", "r", "regenerate", "esc", "back")
}

func (s *secretScreen) view(a *app, w, h int) []string {
	if s.value == "" {
		s.value = s.gen()
	}
	words := strings.Count(s.value, "-") + 1
	out := []string{fgB(s.title), ""}
	bw := min(w, utf8.RuneCountInString(s.value)+10)
	for _, l := range box([]string{"", "   " + accentB(s.value), ""}, bw, accent) {
		out = append(out, "  "+l)
	}
	out = append(out,
		dim(fmt.Sprintf("  %d words · %d bits of entropy", words, words*11)),
		"",
		warn(glyph.warn)+" "+fg("Write it down now. It isn't stored anywhere."),
		"  "+muted("Lose it and the vault can't be opened by anyone, including you."),
	)
	return out
}

func (s *secretScreen) key(a *app, k keyEv) {
	switch {
	case k.k == kEnter:
		s.next(s.value)
	case k.k == kRune && k.r == 'r':
		s.value = s.gen()
	case k.k == kEsc:
		a.pop()
	}
}

// ---- review form ----

type formRow struct{ label, value string }

type formOpt struct {
	label  string
	toggle *bool
	danger bool
	action func()
}

type formScreen struct {
	name  string
	title string
	rows  []formRow
	note  []string
	opts  []formOpt
	sel   int
}

func (f *formScreen) crumb() string { return f.name }
func (f *formScreen) help() string {
	return keyHelp("↑↓", "move", "space", "toggle", "enter", "go", "esc", "back")
}

func (f *formScreen) view(a *app, w, h int) []string {
	out := []string{fgB(f.title), ""}
	lw := 0
	for _, r := range f.rows {
		lw = max(lw, utf8.RuneCountInString(r.label))
	}
	for _, r := range f.rows {
		out = append(out, "  "+dim(padRight(r.label, lw+3))+r.value)
	}
	if len(f.note) > 0 {
		out = append(out, "")
		out = append(out, f.note...)
	}
	out = append(out, "")
	for i, o := range f.opts {
		sel := i == f.sel
		var line string
		if o.toggle != nil {
			mark := dim("[ ]")
			if *o.toggle {
				mark = accent("[" + glyph.check + "]")
				if o.danger {
					mark = warn("[" + glyph.check + "]")
				}
			}
			label := muted(o.label)
			if sel {
				label = fgB(o.label)
			}
			line = mark + " " + label
		} else {
			if sel {
				line = accentB(glyph.arrow + " " + o.label)
			} else {
				line = muted(glyph.arrow + " " + o.label)
			}
		}
		if sel {
			out = append(out, accentB(glyph.sel+" ")+line)
		} else {
			out = append(out, "  "+line)
		}
	}
	return out
}

func (f *formScreen) key(a *app, k keyEv) {
	switch k.k {
	case kUp:
		f.sel = (f.sel - 1 + len(f.opts)) % len(f.opts)
	case kDown, kTab:
		f.sel = (f.sel + 1) % len(f.opts)
	case kEnter, kRune:
		if k.k == kRune && k.r != ' ' {
			return
		}
		o := f.opts[f.sel]
		if o.toggle != nil {
			*o.toggle = !*o.toggle
			return
		}
		if k.k == kEnter && o.action != nil {
			o.action()
		}
	case kEsc:
		a.pop()
	}
}

// ---- background task ----

type outcome struct {
	title string
	lines []string
	qr    []string
	copy  string // offered on the result screen under "c"
}

type taskScreen struct {
	name     string
	title    string
	pb       *progressBar
	cancel   context.CancelFunc
	stopping bool
	lines    []string
	qr       []string
	log      []string
	copy     string
}

func (t *taskScreen) crumb() string { return t.name }
func (t *taskScreen) help() string {
	if t.cancel != nil && t.copy != "" {
		return keyHelp("c", "copy link", "esc", "stop sharing")
	}
	if t.cancel != nil {
		return keyHelp("esc", "stop")
	}
	return keyHelp("", "working, hang tight…")
}

func (t *taskScreen) view(a *app, w, h int) []string {
	title := t.title
	if t.stopping {
		title = "Stopping…"
	}
	out := []string{accent(a.spinner()) + " " + fgB(title), ""}
	if t.pb != nil {
		label, cur, total, el := t.pb.Snapshot()
		if cur > 0 || total > 0 {
			out = append(out, progressLine(tp, label, cur, total, el, min(w, 84), a.frame), "")
		}
	}
	out = append(out, t.lines...)
	if len(t.qr) > 0 {
		if len(out)+len(t.qr)+len(t.log)+1 <= h {
			out = append(out, "")
			out = append(out, t.qr...)
		} else {
			out = append(out, "", dim("(make the terminal taller to show a QR code)"))
		}
	}
	if len(t.log) > 0 {
		out = append(out, "")
		for _, l := range t.log[max(0, len(t.log)-4):] {
			out = append(out, accent(glyph.bullet)+" "+muted(l))
		}
	}
	return out
}

func (t *taskScreen) key(a *app, k keyEv) {
	if k.k == kRune && k.r == 'c' && t.copy != "" {
		a.copyText(t.copy)
		return
	}
	if k.k != kEsc {
		return
	}
	if t.cancel != nil {
		t.stopping = true
		t.cancel()
		return
	}
	a.say("Working; stopping now could leave a half-written file behind.")
}

// noticeWriter forwards engine notices to the running task's log.
type noticeWriter struct {
	a *app
	t *taskScreen
}

func (n noticeWriter) Write(p []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			n.a.post(func() { n.t.log = append(n.t.log, cleanText(l)) })
		}
	}
	return len(p), nil
}

// runTask pushes t and runs work in the background, then shows the outcome.
func (a *app) runTask(t *taskScreen, failTitle string, cancellable bool, work func(ctx context.Context, t *taskScreen) (outcome, error)) {
	ctx, cancel := context.WithCancel(context.Background())
	if cancellable {
		t.cancel = cancel
	}
	a.push(t)
	notices = noticeWriter{a, t}
	go func() {
		res, err := work(ctx, t)
		a.post(func() {
			cancel()
			notices = io.Discard
			if err != nil {
				msg, hint := friendlyError(err)
				lines := []string{fg(msg)}
				if hint != "" {
					lines = append(lines, "", muted(hint))
				}
				a.replace(&resultScreen{name: t.name, ok: false, title: failTitle, lines: lines})
				return
			}
			if res.title == "" {
				return // the work replaced the screen itself
			}
			a.replace(&resultScreen{name: t.name, ok: true, title: res.title, lines: res.lines, qr: res.qr, copy: res.copy})
		})
	}()
}

// ---- result ----

type resultScreen struct {
	name  string
	ok    bool
	title string
	lines []string
	qr    []string
	copy  string
}

func (r *resultScreen) crumb() string { return r.name }
func (r *resultScreen) help() string {
	if r.copy != "" {
		return keyHelp("c", "copy", "enter", "done")
	}
	return keyHelp("enter", "done", "esc", "back")
}

func (r *resultScreen) view(a *app, w, h int) []string {
	var out []string
	if r.ok {
		out = append(out, accentB(glyph.ok+" ")+fgB(r.title))
	} else {
		out = append(out, warnB(glyph.fail+" ")+fgB(r.title))
	}
	out = append(out, "")
	for _, l := range r.lines {
		out = append(out, "  "+l)
	}
	if len(r.qr) > 0 {
		if len(out)+len(r.qr)+1 <= h {
			out = append(out, "")
			for _, l := range r.qr {
				out = append(out, "  "+l)
			}
		} else {
			out = append(out, "", "  "+dim("(make the terminal taller to show a QR code)"))
		}
	}
	return out
}

func (r *resultScreen) key(a *app, k keyEv) {
	if k.k == kRune && k.r == 'c' && r.copy != "" {
		a.copyText(r.copy)
		return
	}
	switch k.k {
	case kEnter:
		a.home()
	case kEsc:
		if r.ok {
			a.home()
		} else {
			a.pop()
		}
	}
}

// ---- scrolling text viewer ----

type viewerScreen struct {
	name  string
	title string
	sub   string
	lines []string
	top   int
	raw   []byte // file contents, for copying
}

func (v *viewerScreen) crumb() string { return v.name }
func (v *viewerScreen) help() string {
	if v.raw != nil {
		return keyHelp("↑↓", "scroll", "pgup/pgdn", "page", "c", "copy (clears in 30s)", "esc", "back")
	}
	return keyHelp("↑↓", "scroll", "pgup/pgdn", "page", "esc", "back")
}

func (v *viewerScreen) view(a *app, w, h int) []string {
	out := []string{fgB(v.title) + "  " + dim(v.sub), track(strings.Repeat(glyph.rule, w))}
	room := h - len(out)
	v.top = max(0, min(v.top, len(v.lines)-room))
	gutter := len(fmt.Sprint(len(v.lines)))
	for i := v.top; i < len(v.lines) && i < v.top+room; i++ {
		out = append(out, dim(fmt.Sprintf("%*d ", gutter, i+1))+track(glyph.boxV+" ")+fg(v.lines[i]))
	}
	return out
}

func (v *viewerScreen) key(a *app, k keyEv) {
	page := max(1, a.h-10)
	switch k.k {
	case kUp:
		v.top--
	case kDown:
		v.top++
	case kPgUp:
		v.top -= page
	case kPgDn, kRune:
		if k.k == kRune && k.r == 'c' && v.raw != nil {
			a.copySecret(clipValue(v.raw))
			return
		}
		if k.k == kRune && k.r != ' ' {
			return
		}
		v.top += page
	case kHome:
		v.top = 0
	case kEnd:
		v.top = len(v.lines)
	case kEsc, kLeft, kEnter:
		a.pop()
	}
	v.top = max(0, v.top)
}
