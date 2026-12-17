package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// settingsScreen edits the config file; changes apply immediately.
type settingsScreen struct {
	sel int
	err string
}

func (a *app) flowSettings() { a.push(&settingsScreen{}) }

func (s *settingsScreen) crumb() string { return "Settings" }
func (s *settingsScreen) help() string {
	return keyHelp("↑↓", "move", "←→/enter", "change", "d", "default", "esc", "back")
}

func (s *settingsScreen) view(a *app, w, h int) []string {
	out := []string{fgB("Settings") + "  " + dim(cleanText(prettyPath(cfg.path))), ""}
	room := h - 6
	top := max(0, s.sel-room+1)
	section := ""
	rows := 0
	for i, k := range confKeys {
		sec, name, _ := strings.Cut(k.name, ".")
		if i < top {
			continue
		}
		if rows >= room {
			break
		}
		if sec != section {
			section = sec
			out = append(out, accDim(sec))
			rows++
		}
		v := cfg.str(k.name)
		shown := v
		if shown == "" {
			shown = "(unset)"
		}
		if len(k.choices) > 0 || k.isInt() {
			shown = glyph.step + " " + shown
		}
		src := ""
		switch src0 := cfg.src[k.name]; {
		case strings.HasPrefix(src0, "env"):
			src = warn(src0 + " overrides")
		case src0 != "default":
			src = accDim("set")
		}
		var line string
		if i == s.sel {
			line = accentB(glyph.sel+" ") + fgB(padRight(name, 16)) + accent(padRight(clip(shown, 28), 30)) + src
		} else {
			valStyle := muted
			if cfg.fromConfig(k.name) {
				valStyle = fg
			}
			line = "  " + muted(padRight(name, 16)) + valStyle(padRight(clip(shown, 28), 30)) + src
		}
		out = append(out, line)
		rows++
	}
	k := confKeys[s.sel]
	out = append(out, "", dim(k.help))
	if s.err != "" {
		out = append(out, warn(glyph.fail+" "+s.err))
	}
	return out
}

func (s *settingsScreen) key(a *app, k keyEv) {
	n := len(confKeys)
	ck := &confKeys[s.sel]
	switch k.k {
	case kUp:
		s.sel = (s.sel - 1 + n) % n
		s.err = ""
	case kDown, kTab:
		s.sel = (s.sel + 1) % n
		s.err = ""
	case kRight, kEnter, kLeft:
		step := 1
		if k.k == kLeft {
			step = -1
		}
		switch {
		case len(ck.choices) > 0:
			i := slices.Index(ck.choices, cfg.str(ck.name))
			s.set(a, ck.name, ck.choices[(i+step+len(ck.choices))%len(ck.choices)])
		case ck.isInt():
			v := min(ck.max, max(ck.min, cfg.integer(ck.name)+step))
			s.set(a, ck.name, strconv.Itoa(v))
		case k.k == kEnter:
			in := &inputScreen{name: ck.name, label: ck.help, value: []rune(cfg.str(ck.name))}
			if ck.name == "look.accent" {
				in.placeholder = "#10b981"
			}
			in.submit = func(v string) error {
				v = strings.TrimSpace(v)
				if err := ck.validate(v); err != nil {
					return err
				}
				if err := s.write(ck.name, v, v == ""); err != nil {
					return err
				}
				a.pop()
				return nil
			}
			a.push(in)
		}
	case kRune:
		if k.r == 'd' {
			if err := s.write(ck.name, "", true); err != nil {
				s.err = err.Error()
			}
		}
	case kEsc:
		a.pop()
	}
}

func (s *settingsScreen) set(a *app, key, val string) {
	if err := s.write(key, val, false); err != nil {
		s.err = err.Error()
	}
}

// write saves one setting, reloads the config and re-applies the look.
func (s *settingsScreen) write(key, val string, remove bool) error {
	if err := setConfigValue(cfg.path, key, val, remove); err != nil {
		msg, _ := friendlyError(err)
		return errors.New(msg)
	}
	cfg = loadConfig()
	applyLook(cfg)
	tp = colorFor(os.Stdout)
	s.err = ""
	if ck := findConfKey(key); ck != nil && strings.HasPrefix(cfg.src[key], "env") {
		s.err = fmt.Sprintf("saved, but %s in your environment overrides it", ck.envName())
	}
	return nil
}
