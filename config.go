package main

// A small "key = value" config file with [sections] and # comments.
// Precedence: flags > environment > config file > built-in defaults.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

type confKey struct {
	name    string   // section.key
	def     string   // built-in default
	help    string   // one-line description
	choices []string // allowed values (enum/bool); empty = free-form
	min     int      // for ints (max > 0 means int)
	max     int
	path    bool // value is a file path (~ expanded)
}

var (
	boolChoices = []string{"true", "false"}
	hexColor    = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

var confKeys = []confKey{
	{name: "look.theme", def: "noir", choices: []string{"noir", "mono"}, help: "colour theme: noir (emerald on zinc) or mono (bold/dim only)"},
	{name: "look.accent", def: "", help: "accent colour override as #rrggbb (noir theme), e.g. #10b981"},
	{name: "look.color", def: "auto", choices: []string{"auto", "always", "never"}, help: "use colour: auto (terminals only), always, never; NO_COLOR still wins"},
	{name: "look.symbols", def: "unicode", choices: []string{"unicode", "ascii"}, help: "unicode (◆ ◇ ✓) or ascii ([L] [!] ok) for limited fonts"},
	{name: "look.mark-originals", def: "true", choices: boolChoices, help: "flag plaintext files/folders that also have a vault next to them"},
	{name: "lock.generate", def: "false", choices: boolChoices, help: "lock with a generated passphrase unless told otherwise (--gen=false)"},
	{name: "lock.words", def: "6", min: 4, max: 24, help: "words in a generated passphrase (11 bits each)"},
	{name: "lock.shred", def: "off", choices: []string{"off", "ask", "always"}, help: "after a verified lock: off, ask to shred the original, or always shred it"},
	{name: "lock.passes", def: "3", min: 1, max: 35, help: "overwrite passes when shredding"},
	{name: "share.via", def: "litterbox", choices: shareTransports, help: "default share transport"},
	{name: "share.expire", def: "24h", choices: []string{"1h", "12h", "24h", "72h"}, help: "litterbox link lifetime"},
	{name: "share.downloads", def: "1", min: 0, max: 1000, help: "local/tailscale/tor: stop after N downloads (0 = until stopped)"},
	{name: "keys.identity", def: "", path: true, help: "default private key file for key-locked vaults (a path, never the key itself)"},
}

func findConfKey(name string) *confKey {
	for i := range confKeys {
		if confKeys[i].name == name {
			return &confKeys[i]
		}
	}
	return nil
}

func (k *confKey) isInt() bool { return k.max > 0 }

func (k *confKey) envName() string {
	return "LOCKBOX_" + strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(k.name))
}

// validate checks v without ever echoing it (a misplaced secret must not be printed).
func (k *confKey) validate(v string) error {
	if strings.Contains(v, "AGE-SECRET-KEY-") || strings.Contains(v, "PRIVATE KEY") {
		return errors.New("looks like key material; the config only stores paths (keys.identity = ~/.config/lockbox/key.txt)")
	}
	switch {
	case len(k.choices) > 0:
		for _, c := range k.choices {
			if v == c {
				return nil
			}
		}
		return fmt.Errorf("must be one of: %s", strings.Join(k.choices, ", "))
	case k.isInt():
		n, err := strconv.Atoi(v)
		if err != nil || n < k.min || n > k.max {
			return fmt.Errorf("must be a number from %d to %d", k.min, k.max)
		}
	case k.name == "look.accent":
		if v != "" && !hexColor.MatchString(v) {
			return errors.New("must look like #10b981")
		}
	}
	return nil
}

type config struct {
	path     string
	vals     map[string]string
	src      map[string]string
	warnings []string
}

var cfg = defaultConfig()

func defaultConfig() *config {
	c := &config{vals: map[string]string{}, src: map[string]string{}}
	for _, k := range confKeys {
		c.vals[k.name], c.src[k.name] = k.def, "default"
	}
	return c
}

func configPath() string {
	if p := os.Getenv("LOCKBOX_CONFIG"); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		if d, err := os.UserConfigDir(); err == nil {
			return filepath.Join(d, "lockbox", "config")
		}
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "lockbox", "config")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "lockbox", "config")
}

// loadConfig reads defaults, then the file, then LOCKBOX_* environment overrides.
func loadConfig() *config {
	c := defaultConfig()
	c.path = configPath()
	if f, err := os.Open(c.path); err == nil {
		c.parse(f)
		f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		c.warnings = append(c.warnings, fmt.Sprintf("can't read %s: %v", c.path, err))
	}
	for _, k := range confKeys {
		if v, ok := os.LookupEnv(k.envName()); ok {
			v = strings.TrimSpace(v)
			if err := k.validate(v); err != nil {
				c.warnings = append(c.warnings, fmt.Sprintf("%s: %v (ignored)", k.envName(), err))
				continue
			}
			c.vals[k.name], c.src[k.name] = v, "env "+k.envName()
		}
	}
	return c
}

// parseLine splits a config line. It returns section != "" for "[section]"
// headers and ok=false for blanks and comments.
func parseLine(line string) (section, key, val string, ok bool) {
	s := strings.TrimSpace(line)
	if s == "" || s[0] == '#' || s[0] == ';' {
		return "", "", "", false
	}
	if s[0] == '[' && strings.HasSuffix(s, "]") {
		return strings.ToLower(strings.TrimSpace(s[1 : len(s)-1])), "", "", true
	}
	k, v, found := strings.Cut(s, "=")
	if !found {
		return "", strings.TrimSpace(s), "", true
	}
	v = strings.TrimSpace(v)
	if i := strings.Index(v, " #"); i >= 0 { // inline comment
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = v[1 : len(v)-1]
	}
	return "", strings.ToLower(strings.TrimSpace(k)), v, true
}

func (c *config) parse(r io.Reader) {
	sc := bufio.NewScanner(r)
	section := ""
	for n := 1; sc.Scan(); n++ {
		sec, key, val, ok := parseLine(sc.Text())
		if !ok {
			continue
		}
		if sec != "" {
			section = sec
			continue
		}
		full := key
		if section != "" && !strings.Contains(key, ".") {
			full = section + "." + key
		}
		k := findConfKey(full)
		if k == nil {
			msg := fmt.Sprintf("line %d: unknown setting %q", n, full)
			if s := suggestKey(full); s != "" {
				msg += fmt.Sprintf(" (did you mean %s?)", s)
			}
			c.warnings = append(c.warnings, msg)
			continue
		}
		if err := k.validate(val); err != nil {
			c.warnings = append(c.warnings, fmt.Sprintf("line %d: %s %v (using %s)", n, full, err, c.vals[full]))
			continue
		}
		c.vals[full], c.src[full] = val, fmt.Sprintf("file:%d", n)
	}
}

func suggestKey(s string) string {
	best, bestD := "", 4
	for _, k := range confKeys {
		if d := editDistance(s, k.name); d < bestD {
			best, bestD = k.name, d
		}
	}
	return best
}

func (c *config) str(k string) string { return c.vals[k] }
func (c *config) boolean(k string) bool {
	return c.vals[k] == "true"
}
func (c *config) integer(k string) int {
	n, _ := strconv.Atoi(c.vals[k])
	return n
}
func (c *config) pathVal(k string) string { return expandHome(c.vals[k]) }

// fromConfig reports whether key k was set by the file or environment.
func (c *config) fromConfig(k string) bool { return c.src[k] != "default" }

// ---- editing the file in place (comments and order are preserved) ----

func configTemplate() string {
	var b strings.Builder
	b.WriteString("# lockbox config. Flags and LOCKBOX_* environment variables override these.\n")
	b.WriteString("# Uncomment a line to change it. Run `lockbox config` to see what's in effect.\n")
	section := ""
	for _, k := range confKeys {
		sec, name, _ := strings.Cut(k.name, ".")
		if sec != section {
			fmt.Fprintf(&b, "\n[%s]\n", sec)
			section = sec
		}
		fmt.Fprintf(&b, "# %s\n", k.help)
		fmt.Fprintf(&b, "# %s = %s\n", name, k.def)
	}
	return b.String()
}

func ensureConfigFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(configTemplate()), 0o600)
}

// setConfigValue writes key = val (or removes it when remove is true),
// replacing an existing line or adding one under its [section].
func setConfigValue(path, key, val string, remove bool) error {
	k := findConfKey(key)
	if k == nil {
		msg := fmt.Sprintf("unknown setting %q", key)
		if s := suggestKey(key); s != "" {
			return withHint(errors.New(msg), "did you mean "+s+"? run 'lockbox config' to list settings")
		}
		return withHint(errors.New(msg), "run 'lockbox config' to list settings")
	}
	if !remove {
		if err := k.validate(val); err != nil {
			return fmt.Errorf("%s %v", key, err)
		}
	}
	if err := ensureConfigFile(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sec, name, _ := strings.Cut(key, ".")
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	newLine := name + " = " + val
	if strings.ContainsAny(val, "#\"") || strings.HasPrefix(val, " ") {
		newLine = name + " = \"" + val + "\""
	}
	if val == "" || strings.HasPrefix(val, "#") {
		newLine = name + " = \"" + val + "\""
	}

	section, secEnd, done := "", -1, false
	var out []string
	for _, l := range lines {
		s, kk, _, ok := parseLine(l)
		if ok && s != "" {
			section = s
		}
		if ok && s == "" && !done {
			full := kk
			if section != "" && !strings.Contains(kk, ".") {
				full = section + "." + kk
			}
			if full == key {
				done = true
				if !remove {
					out = append(out, newLine)
				}
				continue
			}
		}
		out = append(out, l)
		if section == sec {
			secEnd = len(out)
		}
	}
	if !done && !remove {
		// Prefer un-commenting the template's "# name = default" line.
		section = ""
		for i, l := range out {
			if sec2, _, _, ok := parseLine(l); ok && sec2 != "" {
				section = sec2
				continue
			}
			t := strings.TrimSpace(l)
			if section == sec && strings.HasPrefix(t, "#") {
				if kk, _, ok := strings.Cut(strings.TrimSpace(strings.TrimLeft(t, "#")), "="); ok && strings.TrimSpace(kk) == name {
					out[i] = newLine
					done = true
					break
				}
			}
		}
	}
	if !done && !remove {
		if secEnd < 0 {
			out = append(out, "", "["+sec+"]", newLine)
		} else {
			// Insert after the last line of the section, skipping trailing blanks/comments.
			at := secEnd
			for at > 0 && strings.TrimSpace(out[at-1]) == "" {
				at--
			}
			out = append(out[:at], append([]string{newLine}, out[at:]...)...)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- lockbox config ----

func cmdConfig(args []string) error {
	fs := newFlags("config")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	sub := "list"
	if len(pos) > 0 {
		sub, pos = pos[0], pos[1:]
	}
	need := func(n int, usage string) error {
		if len(pos) != n {
			return &usageError{"config", "usage: lockbox config " + usage}
		}
		return nil
	}
	switch sub {
	case "list", "ls", "show":
		if err := need(0, "list"); err != nil {
			return err
		}
		printConfig(cfg)
		return nil
	case "path":
		fmt.Println(cfg.path)
		return nil
	case "get":
		if err := need(1, "get <key>"); err != nil {
			return err
		}
		if findConfKey(pos[0]) == nil {
			return setConfigValue(cfg.path, pos[0], "", true) // reuses the unknown-key error
		}
		fmt.Println(cfg.str(pos[0]))
		return nil
	case "set":
		if err := need(2, "set <key> <value>"); err != nil {
			return err
		}
		if err := setConfigValue(cfg.path, pos[0], pos[1], false); err != nil {
			return err
		}
		okf("%s = %s %s", em(pos[0]), pos[1], pe.paint(sDim, "("+cfg.path+")"))
		if k := findConfKey(pos[0]); k != nil {
			if v, ok := os.LookupEnv(k.envName()); ok && v != "" {
				warnf("%s is set in the environment and overrides this", k.envName())
			}
		}
		return nil
	case "unset", "reset":
		if err := need(1, "unset <key>"); err != nil {
			return err
		}
		if err := setConfigValue(cfg.path, pos[0], "", true); err != nil {
			return err
		}
		okf("%s back to default (%s)", em(pos[0]), findConfKey(pos[0]).def)
		return nil
	case "edit":
		if err := ensureConfigFile(cfg.path); err != nil {
			return err
		}
		editor := os.Getenv("VISUAL")
		if editor == "" {
			editor = os.Getenv("EDITOR")
		}
		if editor == "" {
			editor = "vi"
			if runtime.GOOS == "windows" {
				editor = "notepad"
			}
		}
		parts := strings.Fields(editor)
		cmd := exec.Command(parts[0], append(parts[1:], cfg.path)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("editor %q: %w", editor, err)
		}
		c := loadConfig()
		if len(c.warnings) == 0 {
			okf("config looks good")
		}
		for _, w := range c.warnings {
			warnf("config %s", w)
		}
		return nil
	default:
		return &usageError{"config", fmt.Sprintf("unknown config command %q (list, get, set, unset, edit, path)", sub)}
	}
}

func printConfig(c *config) {
	fmt.Printf("%s %s\n", po.paint(sDim, "file"), c.path)
	section := ""
	for _, k := range confKeys {
		sec, name, _ := strings.Cut(k.name, ".")
		if sec != section {
			fmt.Printf("\n%s\n", po.paint(sAccent+";1", "["+sec+"]"))
			section = sec
		}
		v := c.vals[k.name]
		shown := v
		if shown == "" {
			shown = po.paint(sDim, "(unset)")
		} else if c.fromConfig(k.name) {
			shown = po.paint(sAccent, v)
		}
		src := c.src[k.name]
		fmt.Printf("  %-15s %s  %s\n", name, padRight(shown, 12), po.paint(sDim, src))
	}
	fmt.Printf("\n%s\n", po.paint(sDim, "change one: lockbox config set lock.words 8   ·   all: lockbox config edit"))
	for _, w := range c.warnings {
		fmt.Fprintf(os.Stderr, "%s config %s\n", pe.paint(sWarn, glyph.warn), w)
	}
}
