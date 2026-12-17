package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if body != "" {
		must(t, os.WriteFile(p, []byte(body), 0o600))
	}
	t.Setenv("LOCKBOX_CONFIG", p)
	return p
}

func TestConfigParseAndPrecedence(t *testing.T) {
	withConfig(t, `# comment
[look]
theme = mono
accent = #ff8800   # inline comment
colour = never

[lock]
words = 9
shred = sometimes
passphrase = AGE-SECRET-KEY-1QQQQ
`)
	t.Setenv("LOCKBOX_LOCK_PASSES", "7")
	c := loadConfig()
	if c.str("look.theme") != "mono" || c.str("look.accent") != "#ff8800" || c.integer("lock.words") != 9 {
		t.Fatalf("parsed values wrong: %v", c.vals)
	}
	if c.integer("lock.passes") != 7 || !strings.HasPrefix(c.src["lock.passes"], "env") {
		t.Fatalf("env should override: %v %v", c.vals["lock.passes"], c.src["lock.passes"])
	}
	if c.str("lock.shred") != "off" {
		t.Fatalf("invalid value should fall back to default, got %q", c.str("lock.shred"))
	}
	all := strings.Join(c.warnings, "\n")
	for _, want := range []string{"look.colour", "did you mean look.color", "lock.shred", "lock.passphrase"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings missing %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "AGE-SECRET-KEY") {
		t.Fatal("warnings must never echo secret-looking values")
	}
}

func TestConfigSetPreservesComments(t *testing.T) {
	p := withConfig(t, "# keep me\n[lock]\nwords = 6 # my note\n")
	must(t, setConfigValue(p, "lock.words", "8", false))
	must(t, setConfigValue(p, "share.via", "local", false))
	must(t, setConfigValue(p, "lock.passes", "5", false))
	b, _ := os.ReadFile(p)
	s := string(b)
	if !strings.Contains(s, "# keep me") || !strings.Contains(s, "words = 8") || !strings.Contains(s, "[share]\nvia = local") {
		t.Fatalf("unexpected file:\n%s", s)
	}
	if strings.Index(s, "passes = 5") > strings.Index(s, "[share]") {
		t.Fatalf("lock.passes should be added under [lock]:\n%s", s)
	}
	c := loadConfig()
	if c.integer("lock.words") != 8 || c.str("share.via") != "local" || c.integer("lock.passes") != 5 {
		t.Fatalf("round trip failed: %v", c.vals)
	}
	must(t, setConfigValue(p, "lock.words", "", true))
	if loadConfig().integer("lock.words") != 6 {
		t.Fatal("unset should restore the default")
	}
	if err := setConfigValue(p, "lock.words", "99", false); err == nil {
		t.Fatal("out-of-range value accepted")
	}
	if err := setConfigValue(p, "keys.identity", "AGE-SECRET-KEY-1ABC", false); err == nil {
		t.Fatal("secret key material accepted")
	}
	if err := setConfigValue(p, "look.acent", "#000000", false); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestConfigTemplateParsesClean(t *testing.T) {
	p := withConfig(t, configTemplate())
	_ = p
	if c := loadConfig(); len(c.warnings) != 0 {
		t.Fatalf("template produced warnings: %v", c.warnings)
	}
	for _, k := range confKeys {
		if err := k.validate(k.def); err != nil {
			t.Errorf("default for %s is invalid: %v", k.name, err)
		}
	}
}

func TestOriginalOfAndScan(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "demo"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "demo.lbx"), []byte("age-encryption.org/v1\n-> scrypt abc 18\n---\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "demo-2.lbx"), []byte("age-encryption.org/v1\n-> X25519 abc\n---\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "lonely.lbx"), []byte("age-encryption.org/v1\n-> scrypt abc 18\n---\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "fake.lbx"), []byte("not a vault"), 0o600))
	vs, err := scanVaults(dir, false)
	must(t, err)
	if len(vs) != 3 {
		t.Fatalf("expected 3 vaults, got %d", len(vs))
	}
	got := map[string]string{}
	for _, v := range vs {
		got[filepath.Base(v.path)] = filepath.Base(v.original)
	}
	if got["demo.lbx"] != "demo" || got["demo-2.lbx"] != "demo" || got["lonely.lbx"] != "." && got["lonely.lbx"] != "" {
		t.Fatalf("originals: %v", got)
	}
}

func TestApplyLookASCIIAndMono(t *testing.T) {
	t.Cleanup(func() { applyLook(defaultConfig()) })
	c := defaultConfig()
	c.vals["look.symbols"], c.vals["look.theme"] = "ascii", "mono"
	applyLook(c)
	if glyph.vault != "[L]" || sAccent != "1" {
		t.Fatalf("ascii/mono not applied: %q %q", glyph.vault, sAccent)
	}
	c = defaultConfig()
	c.vals["look.accent"] = "#ff8800"
	applyLook(c)
	if sAccent != "38;2;255;136;0" {
		t.Fatalf("accent override = %q", sAccent)
	}
}
