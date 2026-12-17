package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// ---- file picker ----

type pickMode int

const (
	pickAny   pickMode = iota // files and folders
	pickVault                 // .lbx files
)

type pickEntry struct {
	name    string
	dir     bool
	vault   bool
	size    int64
	special int    // 0 normal, 1 "..", 2 "use this folder"
	twinOf  string // for plaintext with a vault next to it: the vault's name
}

type pickerScreen struct {
	name   string
	title  string
	mode   pickMode
	dir    string
	all    []pickEntry
	shown  []pickEntry
	sel    int
	top    int
	filter []rune
	err    string
	kinds  map[string]string
	choose func(path string) error
}

func (a *app) picker(name, title string, mode pickMode, choose func(path string) error) *pickerScreen {
	p := &pickerScreen{name: name, title: title, mode: mode, kinds: map[string]string{}, choose: choose}
	p.load(a.cwd)
	return p
}

func (p *pickerScreen) load(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		p.err = err.Error()
		return
	}
	p.dir, p.err, p.filter, p.sel, p.top = dir, "", nil, 0, 0
	p.all = p.all[:0]
	for _, e := range ents {
		pe := pickEntry{name: e.Name(), dir: e.IsDir()}
		full := filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			if st, err := os.Stat(full); err == nil && st.IsDir() {
				pe.dir = true
			}
		}
		if info, err := e.Info(); err == nil && !pe.dir {
			pe.size = info.Size()
		}
		pe.vault = !pe.dir && strings.HasSuffix(strings.ToLower(pe.name), ext)
		p.all = append(p.all, pe)
	}
	if cfg.boolean("look.mark-originals") {
		idx := map[string]int{}
		for i, e := range p.all {
			idx[e.name] = i
		}
		for _, e := range p.all {
			if !e.vault {
				continue
			}
			if o := originalOf(filepath.Join(dir, e.name)); o != "" {
				if i, ok := idx[filepath.Base(o)]; ok && !p.all[i].vault {
					p.all[i].twinOf = e.name
				}
			}
		}
	}
	sort.SliceStable(p.all, func(i, j int) bool {
		a, b := p.all[i], p.all[j]
		if p.mode == pickVault && a.vault != b.vault {
			return a.vault
		}
		if a.dir != b.dir {
			return a.dir
		}
		return strings.ToLower(a.name) < strings.ToLower(b.name)
	})
	p.refilter()
	// Start on the first real entry (the first vault when picking vaults).
	for i, e := range p.shown {
		if e.special == 0 && (p.mode != pickVault || e.vault) {
			p.sel = i
			break
		}
	}
	if p.mode == pickVault && (p.sel >= len(p.shown) || !p.shown[p.sel].vault) {
		for i, e := range p.shown {
			if e.special == 0 {
				p.sel = i
				break
			}
		}
	}
}

func (p *pickerScreen) refilter() {
	f := strings.ToLower(string(p.filter))
	p.shown = p.shown[:0]
	if f == "" {
		if filepath.Dir(p.dir) != p.dir {
			p.shown = append(p.shown, pickEntry{name: "..", dir: true, special: 1})
		}
		if p.mode == pickAny {
			p.shown = append(p.shown, pickEntry{name: "this folder", dir: true, special: 2})
		}
	}
	for _, e := range p.all {
		hidden := strings.HasPrefix(e.name, ".")
		if hidden && !strings.HasPrefix(f, ".") {
			continue
		}
		if f != "" && !strings.Contains(strings.ToLower(e.name), f) {
			continue
		}
		p.shown = append(p.shown, e)
	}
	p.sel = min(p.sel, max(0, len(p.shown)-1))
}

func (p *pickerScreen) crumb() string { return p.name }

func (p *pickerScreen) help() string {
	if p.mode == pickAny {
		return keyHelp("↑↓", "move", "enter", "open/choose", "tab", "choose folder", "←", "up", "type", "filter", "esc", "back")
	}
	return keyHelp("↑↓", "move", "enter", "open/choose", "←", "up", "type", "filter", "esc", "back")
}

// tuiBase is the directory lockbox was started in; paths under it are shown relative.
var tuiBase string

func prettyPath(p string) string {
	if tuiBase != "" && filepath.IsAbs(p) {
		if rel, err := filepath.Rel(tuiBase, p); err == nil && !strings.HasPrefix(rel, "..") {
			if rel == "." {
				return "./ (here)"
			}
			return rel
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if p == home {
			return "~"
		}
		if strings.HasPrefix(p, home+string(filepath.Separator)) {
			return "~" + p[len(home):]
		}
	}
	return p
}

func (p *pickerScreen) view(a *app, w, h int) []string {
	out := []string{fgB(p.title)}
	loc := accent(glyph.home+" ") + muted(clipLeft(cleanText(prettyPath(p.dir)), w-30))
	if len(p.filter) > 0 {
		loc += "   " + dim("filter ") + accent(string(p.filter)) + accent(glyph.cursor)
	} else {
		loc += "   " + dim("type to filter")
	}
	out = append(out, loc, "")
	if p.err != "" {
		out = append(out, warn(glyph.fail+" "+p.err), "")
	}

	room := max(3, h-len(out)-2)
	if p.sel < p.top {
		p.top = p.sel
	}
	if p.sel >= p.top+room {
		p.top = p.sel - room + 1
	}
	p.top = max(0, min(p.top, max(0, len(p.shown)-room)))

	nameW := max(10, w-30)
	if len(p.shown) == 0 {
		out = append(out, dim("  nothing here"))
	}
	for i := p.top; i < len(p.shown) && i < p.top+room; i++ {
		e := p.shown[i]
		sel := i == p.sel
		var icon, name, right string
		switch {
		case e.special == 1:
			icon, name = glyph.up, ".."
			right = "up"
		case e.special == 2:
			icon, name = glyph.here, "Use this folder"
			right = clip(cleanText(filepath.Base(p.dir)), 18) + "/"
		case e.dir:
			icon, name = glyph.dir, cleanText(e.name)+"/"
			right = "folder"
		case e.vault:
			icon, name = glyph.vault, cleanText(e.name)
			right = humanBytes(e.size)
			if sel {
				right = p.kind(filepath.Join(p.dir, e.name)) + " · " + right
			}
		default:
			icon, name = glyph.file, cleanText(e.name)
			right = humanBytes(e.size)
		}
		if e.twinOf != "" {
			icon = glyph.twin
			right = "plaintext · " + glyph.vault + " " + clip(cleanText(e.twinOf), 24)
		}
		name = clip(name, nameW)
		dimmed := p.mode == pickVault && !e.dir && !e.vault
		var iconS, nameS, rightS string
		switch {
		case sel && e.twinOf != "":
			iconS, nameS, rightS = warn(icon), fgB(name), warn(right)
		case sel:
			iconS, nameS, rightS = accent(icon), fgB(name), muted(right)
		case e.twinOf != "":
			iconS, nameS, rightS = warn(icon), fg(name), warn(right)
		case dimmed:
			iconS, nameS, rightS = track(icon), dim(name), track(right)
		case e.vault:
			iconS, nameS, rightS = accent(icon), fg(name), dim(right)
		case e.dir || e.special != 0:
			iconS, nameS, rightS = accDim(icon), fg(name), dim(right)
		default:
			iconS, nameS, rightS = dim(icon), muted(name), dim(right)
		}
		bar := "  "
		if sel {
			bar = accentB(glyph.sel + " ")
		}
		line := bar + iconS + " " + padRight(nameS, nameW+1)
		line += strings.Repeat(" ", max(1, w-visibleLen(line)-utf8.RuneCountInString(right)-1)) + rightS
		out = append(out, line)
	}
	if len(p.shown) > room {
		out = append(out, dim(fmt.Sprintf("  %d–%d of %d", p.top+1, min(p.top+room, len(p.shown)), len(p.shown))))
	}
	return out
}

func (p *pickerScreen) kind(path string) string {
	if k, ok := p.kinds[path]; ok {
		return k
	}
	k, err := headerKind(path)
	if err != nil {
		k = "not a vault"
	}
	p.kinds[path] = k
	return k
}

func (p *pickerScreen) key(a *app, k keyEv) {
	n := len(p.shown)
	switch k.k {
	case kUp:
		if n > 0 {
			p.sel = (p.sel - 1 + n) % n
		}
	case kDown:
		if n > 0 {
			p.sel = (p.sel + 1) % n
		}
	case kPgUp:
		p.sel = max(0, p.sel-10)
	case kPgDn:
		p.sel = max(0, min(n-1, p.sel+10))
	case kHome:
		p.sel = 0
	case kEnd:
		p.sel = max(0, n-1)
	case kLeft:
		p.up(a)
	case kBackspace:
		if len(p.filter) > 0 {
			p.filter = p.filter[:len(p.filter)-1]
			p.refilter()
		} else {
			p.up(a)
		}
	case kCtrlU:
		p.filter = nil
		p.refilter()
	case kRight:
		if n > 0 && p.shown[p.sel].dir && p.shown[p.sel].special == 0 {
			p.enter(a, filepath.Join(p.dir, p.shown[p.sel].name))
		}
	case kTab:
		if p.mode == pickAny && n > 0 {
			e := p.shown[p.sel]
			switch {
			case e.special == 2:
				p.pick(a, p.dir)
			case e.dir && e.special == 0:
				p.pick(a, filepath.Join(p.dir, e.name))
			}
		}
	case kEnter:
		if n == 0 {
			return
		}
		e := p.shown[p.sel]
		switch {
		case e.special == 1:
			p.up(a)
		case e.special == 2:
			p.pick(a, p.dir)
		case e.dir:
			p.enter(a, filepath.Join(p.dir, e.name))
		default:
			p.pick(a, filepath.Join(p.dir, e.name))
		}
	case kEsc:
		if len(p.filter) > 0 {
			p.filter = nil
			p.refilter()
			return
		}
		a.pop()
	case kRune:
		if k.r == '/' || k.r == filepath.Separator {
			// "demo/" means: open the highlighted folder.
			if n > 0 && p.shown[p.sel].dir && p.shown[p.sel].special == 0 {
				p.enter(a, filepath.Join(p.dir, p.shown[p.sel].name))
			}
			return
		}
		if k.r == '~' && len(p.filter) == 0 {
			if home, err := os.UserHomeDir(); err == nil {
				p.enter(a, home)
			}
			return
		}
		p.filter = append(p.filter, k.r)
		p.sel = 0
		p.refilter()
		if f := strings.ToLower(string(p.filter)); f != "" {
			// Jump to the first prefix match.
			for i, e := range p.shown {
				if strings.HasPrefix(strings.ToLower(e.name), f) {
					p.sel = i
					break
				}
			}
		}
	}
}

func (p *pickerScreen) enter(a *app, dir string) {
	prev := p.dir
	p.load(dir)
	if p.err != "" {
		p.dir = prev
		return
	}
	a.cwd = dir
}

func (p *pickerScreen) up(a *app) {
	child := filepath.Base(p.dir)
	parent := filepath.Dir(p.dir)
	if parent == p.dir {
		return
	}
	p.enter(a, parent)
	for i, e := range p.shown {
		if e.name == child && e.special == 0 {
			p.sel = i
		}
	}
}

func (p *pickerScreen) pick(a *app, path string) {
	if p.mode == pickVault {
		if _, err := inspectHeader(path); err != nil {
			p.err = filepath.Base(path) + " isn't a lockbox vault"
			return
		}
	}
	if err := p.choose(path); err != nil {
		p.err = err.Error()
		return
	}
	p.err = ""
}

// ---- vault browser (in memory) ----

type peekScreen struct {
	vault   string
	creds   *creds
	confirm string // entry awaiting a second x to delete
	entries []archiveEntry
	data    map[string][]byte
	sel     int
	top     int
	files   int
	bytes   int64
}

func newPeek(vault string, c *creds, entries []archiveEntry, data map[string][]byte) *peekScreen {
	s := &peekScreen{vault: vault, creds: c, entries: entries, data: data}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name, "/") {
			s.files++
			s.bytes += e.Size
		}
	}
	return s
}

func (s *peekScreen) crumb() string { return "Peek" }
func (s *peekScreen) help() string {
	if s.confirm != "" {
		return warn("press x again to remove " + cleanText(s.confirm) + " from the vault")
	}
	return keyHelp("↑↓", "move", "enter", "view", "a", "add files", "x", "remove", "esc", "close")
}

func (s *peekScreen) view(a *app, w, h int) []string {
	out := []string{
		fgB(cleanText(filepath.Base(s.vault))) + "  " + dim(fmt.Sprintf("%d files · %s", s.files, humanBytes(s.bytes))),
		accent(glyph.vault+" ") + muted("decrypted in memory only; nothing has been written to disk"),
		"",
	}
	room := max(3, h-len(out)-1)
	if s.sel < s.top {
		s.top = s.sel
	}
	if s.sel >= s.top+room {
		s.top = s.sel - room + 1
	}
	for i := s.top; i < len(s.entries) && i < s.top+room; i++ {
		e := s.entries[i]
		isDir := strings.HasSuffix(e.Name, "/")
		trimmed := strings.TrimSuffix(e.Name, "/")
		depth := strings.Count(trimmed, "/")
		base := cleanText(filepath.Base(trimmed))
		indent := strings.Repeat("  ", depth)
		var name, right string
		switch {
		case isDir:
			name = indent + base + "/"
		case e.Linkname != "":
			name = indent + base + " " + glyph.arrow + " " + cleanText(e.Linkname)
			right = "link"
		default:
			name = indent + base
			right = humanBytes(e.Size)
		}
		name = clip(name, w-16)
		sel := i == s.sel
		var line string
		switch {
		case sel:
			line = accentB(glyph.sel+" ") + fgB(name)
		case isDir:
			line = "  " + accDim(name)
		default:
			line = "  " + fg(name)
		}
		pad := max(1, w-visibleLen(line)-utf8.RuneCountInString(right))
		if sel {
			line += strings.Repeat(" ", pad) + muted(right)
		} else {
			line += strings.Repeat(" ", pad) + dim(right)
		}
		out = append(out, line)
	}
	return out
}

func (s *peekScreen) key(a *app, k keyEv) {
	n := len(s.entries)
	if n == 0 {
		if k.k == kEsc {
			a.home()
		}
		return
	}
	if !(k.k == kRune && k.r == 'x') && s.confirm != "" {
		s.confirm = ""
		a.flash = ""
	}
	switch k.k {
	case kUp:
		s.sel = (s.sel - 1 + n) % n
	case kDown:
		s.sel = (s.sel + 1) % n
	case kPgUp:
		s.sel = max(0, s.sel-10)
	case kPgDn:
		s.sel = min(n-1, s.sel+10)
	case kHome:
		s.sel = 0
	case kEnd:
		s.sel = n - 1
	case kEnter, kRight:
		e := s.entries[s.sel]
		if strings.HasSuffix(e.Name, "/") || e.Linkname != "" {
			return
		}
		a.push(fileViewer(e, s.data[e.Name]))
	case kRune:
		switch k.r {
		case 'a':
			a.peekAdd(s)
		case 'x':
			name := strings.TrimSuffix(s.entries[s.sel].Name, "/")
			if s.sel == 0 {
				a.say("That's the vault's top folder; delete the vault instead.")
				return
			}
			if s.confirm != name {
				s.confirm = name
				a.say("Press x again to remove " + cleanText(name) + " from the vault")
				return
			}
			s.confirm = ""
			a.peekRemove(s, name)
		}
		return
	case kEsc:
		for k, b := range s.data {
			clear(b)
			delete(s.data, k)
		}
		a.home()
	}
}

func fileViewer(e archiveEntry, b []byte) *viewerScreen {
	v := &viewerScreen{name: "View", title: cleanText(filepath.Base(e.Name)), raw: b}
	sub := humanBytes(e.Size)
	if int64(len(b)) < e.Size {
		sub += fmt.Sprintf(" · showing first %s", humanBytes(int64(len(b))))
	}
	if isBinary(b) {
		v.sub = sub + " · binary"
		v.lines = hexLines(b, 4096)
		return v
	}
	v.sub = sub
	for _, l := range strings.Split(string(b), "\n") {
		v.lines = append(v.lines, cleanText(strings.ReplaceAll(strings.TrimRight(l, "\r"), "\t", "    ")))
	}
	return v
}

func isBinary(b []byte) bool {
	n := min(len(b), 8192)
	if strings.ContainsRune(string(b[:n]), 0) {
		return true
	}
	chk := b[:n]
	if n < len(b) || n >= 4 {
		chk = b[:max(0, n-4)] // ignore a rune cut off by the preview limit
	}
	return !utf8.Valid(chk)
}

func hexLines(b []byte, limit int) []string {
	var out []string
	b = b[:min(len(b), limit)]
	for off := 0; off < len(b); off += 16 {
		row := b[off:min(off+16, len(b))]
		var hx, asc strings.Builder
		for i := range 16 {
			if i < len(row) {
				fmt.Fprintf(&hx, "%02x ", row[i])
				c := row[i]
				if c < 0x20 || c > 0x7e {
					c = '.'
				}
				asc.WriteByte(c)
			} else {
				hx.WriteString("   ")
			}
		}
		out = append(out, fmt.Sprintf("%08x  %s %s", off, hx.String(), asc.String()))
	}
	return out
}
