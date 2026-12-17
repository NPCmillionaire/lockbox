package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

func newHome(a *app) screen {
	hs := &homeScreen{menuScreen{root: true}}
	hs.items = []menuItem{
		{'l', "Lock", "Encrypt a file or folder into a vault", false, a.flowLock},
		{'u', "Unlock", "Decrypt a vault and extract its files", false, a.flowUnlock},
		{'p', "Peek", "Look inside a vault without writing to disk", false, a.flowPeek},
		{'s', "Share", "Send via QR code, temporary link or HTML file", false, a.flowShare},
		{'f', "Fetch", "Download and open a share link", false, a.flowFetch},
		{'r', "Rekey", "Change the passphrase on a vault", false, a.flowRekey},
		{'e', "Edit", "Open a vault in a private temp folder, then re-lock changes", false, a.flowEdit},
		{'d', "Drive", "Seal a USB drive and/or add the unlock kit", false, a.flowDrive},
		{'k', "New key", "Create a key pair for public-key locking", false, a.flowKeygen},
		{'o', "Settings", "Theme, symbols, defaults (saved to your config file)", false, a.flowSettings},
		{'x', "Shred", "Overwrite and delete a file or folder for good", true, a.flowShred},
		{'q', "Quit", "", false, func() { a.quit = true }},
	}
	return hs
}

// uniquePath returns p, or p with -2, -3… before the extension if p exists.
func uniquePath(p string) string {
	if _, err := os.Lstat(p); err != nil {
		return p
	}
	e := filepath.Ext(p)
	base := strings.TrimSuffix(p, e)
	for i := 2; ; i++ {
		c := fmt.Sprintf("%s-%d%s", base, i, e)
		if _, err := os.Lstat(c); err != nil {
			return c
		}
	}
}

func describeSource(src string) string {
	st, err := os.Stat(src)
	if err != nil {
		return cleanText(prettyPath(src))
	}
	name := fgB(cleanText(prettyPath(src)))
	if st.IsDir() {
		files := 0
		_ = walkSource(src, archiveOptions{}, func(_ string, _ string, info os.FileInfo) error {
			if info.Mode().IsRegular() {
				files++
			}
			return nil
		})
		return name + "/" + dim(fmt.Sprintf("  %d files · %s", files, humanBytes(measureTree(src, archiveOptions{}))))
	}
	return name + dim("  "+humanBytes(st.Size()))
}

// ---- choosing how to lock ----

type lockMethod struct {
	pass      string
	recipient string
}

func (m lockMethod) describe() string {
	if m.recipient != "" {
		return "public key " + dim(clip(m.recipient, 40))
	}
	return "passphrase " + dim("(scrypt)")
}

func (m lockMethod) keys() ([]age.Recipient, []age.Identity, error) {
	if m.recipient != "" {
		r, err := parseRecipientArg(m.recipient)
		return r, nil, err
	}
	r, id, err := passKeys(m.pass)
	if err != nil {
		return nil, nil, err
	}
	return []age.Recipient{r}, []age.Identity{id}, nil
}

// chooseMethod asks how a vault should be locked, then calls done.
func (a *app) chooseMethod(crumb, intro string, done func(lockMethod)) {
	m := &menuScreen{name: crumb, intro: []string{fgB(intro), muted("You'll need the same thing to open it again.")}}
	if !cfg.boolean("lock.generate") && cfg.fromConfig("lock.generate") {
		m.sel = 1
	}
	m.items = []menuItem{
		{'g', "Generate a passphrase", fmt.Sprintf("%d random words, strong and easy to write down (recommended)", cfg.integer("lock.words")), false, func() {
			a.push(&secretScreen{name: "Passphrase", title: "Your new passphrase", gen: func() string { return genPassphrase(cfg.integer("lock.words")) },
				next: func(p string) { done(lockMethod{pass: p}) }})
		}},
		{'t', "Type my own passphrase", "at least 8 characters", false, func() {
			first := &inputScreen{name: "Passphrase", label: "Passphrase", masked: true, meter: true,
				note: []string{dim("Long and memorable beats short and clever. A sentence works well.")}}
			first.submit = func(v string) error {
				if len([]rune(v)) < 8 {
					return errors.New("use at least 8 characters")
				}
				second := &inputScreen{name: "Confirm", label: "Type it again", masked: true}
				second.submit = func(v2 string) error {
					if v2 != v {
						second.value = nil
						return errors.New("doesn't match; try again (esc to start over)")
					}
					done(lockMethod{pass: v})
					return nil
				}
				a.push(second)
				return nil
			}
			a.push(first)
		}},
		{'k', "Lock to a public key", "age1…, ssh-ed25519 …, github:<user> or a .pub file", false, func() {
			in := &inputScreen{name: "Public key", label: "Recipient", placeholder: "github:alice",
				note: []string{
					dim("Only the matching private key can open the vault."),
					dim("github:<user> uses the SSH keys on their GitHub profile."),
				}}
			in.submit = func(v string) error {
				v = strings.TrimSpace(v)
				if v == "" {
					return errors.New("enter a public key")
				}
				if _, ok, err := tryParseSingleRecipient(v); ok && err != nil {
					return fmt.Errorf("that key doesn't parse: %v", err)
				}
				done(lockMethod{recipient: v})
				return nil
			}
			a.push(in)
		}},
	}
	a.push(m)
}

// ---- asking for an existing vault's credentials ----

// unlockStep asks for whatever opens vault (passphrase or key file), checks
// it against the vault, then calls next with working identities.
func (a *app) unlockStep(crumb, vault string, next func(c *creds)) {
	vh, err := inspectHeader(vault)
	if err != nil {
		a.say(err.Error())
		return
	}
	scrypt := false
	for _, r := range vh.Recipients {
		if r.Type == "scrypt" {
			scrypt = true
		}
	}
	in := &inputScreen{name: crumb}
	name := fgB(cleanText(filepath.Base(vault)))
	if scrypt {
		in.intro = []string{name + dim("  is locked with a passphrase")}
		in.label, in.masked = "Passphrase", true
	} else {
		kind, _ := headerKind(vault)
		in.intro = []string{name + dim("  is locked to "+kind)}
		in.label = "Private key file"
		in.value = []rune(guessIdentity())
		in.note = []string{dim("An age key file or an SSH private key (e.g. ~/.ssh/id_ed25519).")}
	}
	in.submit = func(v string) error {
		if v == "" {
			return errors.New("required")
		}
		in.busy = "checking…"
		go func() {
			c, err := checkCredential(vault, v, scrypt)
			a.post(func() {
				in.busy = ""
				if err != nil {
					in.err = err.Error()
					if errors.Is(err, errWrongKey) {
						in.err = "that doesn't open this vault; try again"
						if scrypt {
							in.value = nil
						}
					}
					return
				}
				next(c)
			})
		}()
		return nil
	}
	a.push(in)
}

func guessIdentity() string {
	if p := cfg.str("keys.identity"); p != "" {
		return p
	}
	if env := os.Getenv("LOCKBOX_IDENTITY"); env != "" && !strings.HasPrefix(env, "AGE-SECRET-KEY-") {
		return env
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{
		filepath.Join(home, ".config", "lockbox", "key.txt"),
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_rsa"),
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// checkCredential builds identities and proves they unwrap the vault's key.
func checkCredential(vault, secret string, scrypt bool) (*creds, error) {
	var ids []age.Identity
	c := &creds{}
	if scrypt {
		c.pass = secret
		_, id, err := passKeys(secret)
		if err != nil {
			return nil, err
		}
		ids = []age.Identity{id}
	} else {
		var err error
		if ids, err = loadIdentities([]string{expandHome(strings.TrimSpace(secret))}); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(vault)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := decryptReader(f, ids); err != nil {
		return nil, err
	}
	c.ids = ids
	c.vh, _ = inspectHeader(vault)
	return c, nil
}

// ---- flows ----

func (a *app) flowLock() {
	a.push(a.picker("Lock", "What do you want to lock?", pickAny, func(src string) error {
		if strings.HasSuffix(strings.ToLower(src), ext) {
			return errors.New("that's already a vault; use Rekey to change its passphrase")
		}
		a.chooseMethod("Lock", "How should "+cleanText(filepath.Base(src))+" be locked?", func(m lockMethod) {
			out := uniquePath(src + ext)
			shred := cfg.str("lock.shred") == "always"
			f := &formScreen{name: "Review", title: "Ready to lock"}
			f.rows = []formRow{
				{"Source", describeSource(src)},
				{"Vault", fg(cleanText(prettyPath(out)))},
				{"Locked with", fg(m.describe())},
			}
			f.note = []string{dim("The vault is test-decrypted before anything else happens.")}
			f.opts = []formOpt{
				{label: "Shred the original once the vault is verified", toggle: &shred, danger: true},
				{label: "Lock it", action: func() { a.runLock(src, out, m, shred) }},
			}
			f.sel = 1
			a.push(f)
		})
		return nil
	}))
}

func (a *app) runLock(src, out string, m lockMethod, shred bool) {
	opts := archiveOptions{}
	pb := newSilentProgress("encrypting", measureTree(src, opts))
	opts.Progress = pb
	t := &taskScreen{name: "Locking", title: "Encrypting " + cleanText(filepath.Base(src)), pb: pb}
	a.runTask(t, "Couldn't lock it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		recips, verify, err := m.keys()
		if err != nil {
			return outcome{}, err
		}
		if len(verify) > 0 {
			pb.Reset("encrypting + verifying", pb.total)
		}
		if err := sealTo(src, out, recips, verify, opts); err != nil {
			return outcome{}, err
		}
		res := outcome{title: "Locked"}
		res.lines = []string{
			dim("vault     ") + accent(glyph.vault+" ") + fgB(cleanText(prettyPath(out))) + dim("  "+humanBytes(fileSize(out))),
		}
		if len(verify) > 0 {
			res.lines = append(res.lines, dim("check     ")+accent(glyph.ok+" ")+fg("decrypted and matched byte for byte"))
		}
		if shred {
			plan, err := planShred(src)
			if err == nil {
				passes := cfg.integer("lock.passes")
				pb.Reset("shredding original", plan.bytes*int64(passes))
				a.post(func() { t.title = "Shredding the original" })
				err = plan.run(passes, pb)
			}
			if err != nil {
				res.lines = append(res.lines, dim("original  ")+warn(glyph.twin+" not shredded: "+err.Error()))
			} else {
				res.lines = append(res.lines, dim("original  ")+accent(glyph.gone+" ")+fg("shredded"))
			}
		} else {
			res.lines = append(res.lines, dim("original  ")+warn(glyph.twin+" still on disk at "+cleanText(prettyPath(src))),
				"", muted("Shred it from the menu (x) once you've checked the vault."))
		}
		return res, nil
	})
}

func (a *app) flowUnlock() {
	a.push(a.picker("Unlock", "Which vault do you want to unlock?", pickVault, func(vault string) error {
		dest := filepath.Dir(vault)
		shred := false
		f := &formScreen{name: "Options", title: "Unlock " + cleanText(filepath.Base(vault))}
		f.rows = []formRow{
			{"Vault", describeSource(vault)},
			{"Extract to", fg(cleanText(prettyPath(dest)))},
		}
		f.note = []string{dim("Nothing is overwritten; extraction fails if the folder already exists.")}
		f.opts = []formOpt{
			{label: "Shred the vault afterwards", toggle: &shred, danger: true},
			{label: "Continue", action: func() {
				a.unlockStep("Unlock", vault, func(c *creds) { a.runUnlock(vault, dest, c.ids, shred) })
			}},
		}
		f.sel = 1
		a.push(f)
		return nil
	}))
}

func (a *app) runUnlock(vault, dest string, ids []age.Identity, shred bool) {
	pb := newSilentProgress("decrypting", fileSize(vault))
	t := &taskScreen{name: "Unlocking", title: "Decrypting " + cleanText(filepath.Base(vault)), pb: pb}
	a.runTask(t, "Couldn't unlock it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		f, err := os.Open(vault)
		if err != nil {
			return outcome{}, err
		}
		final, err := openSealed(&progressReader{r: f, pb: pb}, ids, dest, extractOptions{})
		f.Close()
		if err != nil {
			return outcome{}, err
		}
		res := outcome{title: "Unlocked", lines: []string{dim("files  ") + fgB(cleanText(prettyPath(final)))}}
		if shred {
			if err := shredQuiet(vault, 1, pb); err != nil {
				res.lines = append(res.lines, dim("vault  ")+warn(glyph.fail+" not shredded: "+err.Error()))
			} else {
				res.lines = append(res.lines, dim("vault  ")+accent(glyph.gone+" ")+fg("shredded"))
			}
		}
		return res, nil
	})
}

func shredQuiet(path string, passes int, pb *progressBar) error {
	plan, err := planShred(path)
	if err != nil {
		return err
	}
	pb.Reset("shredding", plan.bytes*int64(passes))
	return plan.run(passes, pb)
}

func (a *app) flowPeek() {
	a.push(a.picker("Peek", "Which vault do you want to look inside?", pickVault, func(vault string) error {
		a.unlockStep("Peek", vault, func(c *creds) { a.loadPeek(vault, c, true) })
		return nil
	}))
}

// loadPeek decrypts vault into memory and shows (or refreshes) the browser.
func (a *app) loadPeek(vault string, c *creds, push bool) {
	pb := newSilentProgress("decrypting in memory", fileSize(vault))
	t := &taskScreen{name: "Peek", title: "Decrypting in memory", pb: pb}
	a.runTask(t, "Couldn't open it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		f, err := os.Open(vault)
		if err != nil {
			return outcome{}, err
		}
		defer f.Close()
		entries, data, err := previewVault(&progressReader{r: f, pb: pb}, c.ids)
		if err != nil {
			return outcome{}, err
		}
		a.post(func() { a.replace(newPeek(vault, c, entries, data)) })
		return outcome{}, nil
	})
}

func (a *app) flowRekey() {
	a.push(a.picker("Rekey", "Which vault gets a new passphrase?", pickVault, func(vault string) error {
		a.unlockStep("Current", vault, func(c *creds) {
			ids := c.ids
			a.chooseMethod("New lock", "How should "+cleanText(filepath.Base(vault))+" be locked from now on?", func(m lockMethod) {
				pb := newSilentProgress("re-encrypting in memory", 0)
				t := &taskScreen{name: "Rekeying", title: "Re-encrypting in memory", pb: pb}
				a.runTask(t, "Couldn't rekey it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
					recips, verify, err := m.keys()
					if err != nil {
						return outcome{}, err
					}
					if err := rekeyVault(vault, vault, ids, recips, verify, pb); err != nil {
						return outcome{}, err
					}
					return outcome{title: "Rekeyed", lines: []string{
						dim("vault  ") + fgB(cleanText(prettyPath(vault))),
						dim("now    ") + fg(m.describe()),
						"",
						muted("The old passphrase no longer opens this file. Old copies elsewhere still use it."),
					}}, nil
				})
			})
		})
		return nil
	}))
}

func (a *app) flowShare() {
	a.push(a.picker("Share", "What do you want to share?", pickAny, func(src string) error {
		isVault := false
		if kind, err := headerKind(src); err == nil && kind != "unknown" {
			isVault = true
		}
		intro := []string{fgB("How should " + cleanText(filepath.Base(src)) + " travel?")}
		if isVault {
			intro = append(intro, muted("It's already a vault, so it's sent as-is; they'll need its passphrase or key."))
		} else {
			intro = append(intro, muted("It's encrypted with a one-time key that travels inside the link, never to a server."))
		}
		m := &menuScreen{name: "Share", intro: intro}
		m.items = append(m.items, menuItem{'l', "Local network", "QR code for a device on your Wi-Fi", false,
			func() { a.runShareLocal(src, isVault) }})
		m.items = append(m.items, menuItem{'t', "Temporary link", "upload to litterbox.catbox.moe; auto-deletes", false, func() {
			e := &menuScreen{name: "Expiry", intro: []string{fgB("Delete the upload after…")}}
			for _, d := range []struct {
				hot      rune
				v, label string
			}{{'1', "1h", "1 hour"}, {'2', "12h", "12 hours"}, {'3', "24h", "24 hours"}, {'4', "72h", "3 days"}} {
				e.items = append(e.items, menuItem{d.hot, d.label, "", false, func() { a.runShareUpload(src, isVault, d.v) }})
			}
			for i, d := range []string{"1h", "12h", "24h", "72h"} {
				if d == cfg.str("share.expire") {
					e.sel = i
				}
			}
			a.push(e)
		}})
		if !isVault {
			m.items = append(m.items, menuItem{'h', "Offline HTML file", "self-decrypting page that works offline", false,
				func() { a.runShareHTML(src) }})
		}
		for i, it := range m.items {
			if map[string]rune{"local": 'l', "litterbox": 't', "html": 'h'}[cfg.str("share.via")] == it.hot {
				m.sel = i
			}
		}
		a.push(m)
		return nil
	}))
}

// sealForShare encrypts src with a fresh one-time key into a temp dir. The
// caller must remove the returned dir.
func sealForShare(src string, pb *progressBar) (blob, dir string, key *age.X25519Identity, err error) {
	key, err = age.GenerateX25519Identity()
	if err != nil {
		return "", "", nil, err
	}
	dir, err = os.MkdirTemp("", "lockbox-share-*")
	if err != nil {
		return "", "", nil, err
	}
	blob = filepath.Join(dir, "share"+ext)
	opts := archiveOptions{Progress: pb}
	pb.Reset("encrypting", measureTree(src, opts))
	if err := sealTo(src, blob, []age.Recipient{key.Recipient()}, []age.Identity{key}, opts); err != nil {
		os.RemoveAll(dir)
		return "", "", nil, err
	}
	return blob, dir, key, nil
}

func qrLines(text string) []string {
	q, err := renderQRTerminal(text)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(q, "\n"), "\n")
}

func (a *app) runShareLocal(src string, isVault bool) {
	pb := newSilentProgress("encrypting", 0)
	t := &taskScreen{name: "Sharing", title: "Preparing", pb: pb}
	a.runTask(t, "Couldn't share it", true, func(ctx context.Context, t *taskScreen) (outcome, error) {
		blob := src
		var key *age.X25519Identity
		if !isVault {
			b, dir, k, err := sealForShare(src, pb)
			if err != nil {
				return outcome{}, err
			}
			defer os.RemoveAll(dir)
			blob, key = b, k
		}
		if ctx.Err() != nil {
			return outcome{title: "Stopped", lines: []string{muted("Nothing was shared.")}}, nil
		}
		label := filepath.Base(src)
		ready := func(info localShareInfo) {
			target := info.RawURLs[0]
			if len(info.WebURLs) > 0 {
				target = info.WebURLs[0]
			}
			link := buildShareLink(target, key)
			qr := qrLines(link)
			a.post(func() {
				wrap := max(20, min(a.w-4, maxContentWidth)-2)
				t.title = "Waiting for the download"
				t.pb = nil
				t.copy = link
				t.lines = []string{muted("Scan the code, or open this link on a device on the same network:"), ""}
				for _, l := range wrapHard(link, wrap) {
					t.lines = append(t.lines, "  "+accent(l))
				}
				t.lines = append(t.lines, "", dim("Works in a browser, or from a terminal with: lockbox fetch '<link>'"))
				t.qr = qr
			})
		}
		downloads := cfg.integer("share.downloads")
		err := serveLocalCtx(ctx, blob, ":8787", downloads, key != nil, label, nil, ready)
		if err != nil && strings.Contains(err.Error(), "address already in use") {
			err = serveLocalCtx(ctx, blob, ":0", downloads, key != nil, label, nil, ready)
		}
		if err != nil {
			return outcome{}, err
		}
		if ctx.Err() != nil {
			return outcome{title: "Stopped sharing", lines: []string{muted("The link no longer works.")}}, nil
		}
		return outcome{title: "Delivered", lines: []string{fg(fmt.Sprintf("Downloaded %d time%s; the link is now dead.", downloads, plural(downloads)))}}, nil
	})
}

func (a *app) runShareUpload(src string, isVault bool, expire string) {
	pb := newSilentProgress("encrypting", 0)
	t := &taskScreen{name: "Sharing", title: "Encrypting", pb: pb}
	a.runTask(t, "Couldn't upload it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		blob := src
		var key *age.X25519Identity
		if !isVault {
			b, dir, k, err := sealForShare(src, pb)
			if err != nil {
				return outcome{}, err
			}
			defer os.RemoveAll(dir)
			blob, key = b, k
		}
		pb.Reset("uploading", fileSize(blob))
		a.post(func() { t.title = "Uploading to litterbox.catbox.moe" })
		link, err := uploadLitterbox(blob, expire, pb)
		if err != nil {
			return outcome{}, err
		}
		full := buildShareLink(link, key)
		res := outcome{title: "Link ready", qr: qrLines(full), copy: full}
		for _, l := range wrapHard(full, 80) {
			res.lines = append(res.lines, accent(l))
		}
		res.lines = append(res.lines, "")
		if key != nil {
			res.lines = append(res.lines, muted("The key is after the '#'; it never reaches the server."))
		} else {
			res.lines = append(res.lines, muted("They'll need the vault's passphrase or key to open it."))
		}
		res.lines = append(res.lines, muted("Expires in "+expire+". Open with: lockbox fetch '<link>'"))
		return res, nil
	})
}

func (a *app) runShareHTML(src string) {
	pb := newSilentProgress("encrypting", 0)
	t := &taskScreen{name: "Sharing", title: "Building the HTML file", pb: pb}
	a.runTask(t, "Couldn't create the file", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		blob, dir, key, err := sealForShare(src, pb)
		if err != nil {
			return outcome{}, err
		}
		defer os.RemoveAll(dir)
		out := uniquePath(filepath.Join(filepath.Dir(src), filepath.Base(defaultHTMLOutPath(src))))
		if err := writeHTMLDrop(blob, out, filepath.Base(src)); err != nil {
			return outcome{}, err
		}
		return outcome{title: "HTML file ready", copy: key.String(), lines: []string{
			dim("file  ") + fgB(cleanText(prettyPath(out))),
			dim("key   ") + accent(key.String()),
			"",
			muted("Open the file in any browser (works offline) and paste the key."),
			warn("!") + " " + fg("Send the key a different way than the file."),
		}}, nil
	})
}

func (a *app) flowFetch() {
	in := &inputScreen{name: "Fetch", label: "Share link", placeholder: "https://…#AGE-SECRET-KEY-1…",
		intro: []string{fgB("Paste the link you were sent"), muted("It's extracted into " + cleanText(prettyPath(a.cwd)))}}
	in.submit = func(v string) error {
		v = strings.TrimSpace(v)
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("that doesn't look like an http(s) link")
		}
		dest := a.cwd
		if u.Fragment != "" {
			a.runFetch(v, dest, "")
			return nil
		}
		pass := &inputScreen{name: "Passphrase", label: "Passphrase", masked: true,
			intro: []string{fg("This link has no key in it, so it's a vault with its own passphrase.")}}
		pass.submit = func(p string) error {
			if p == "" {
				return errors.New("required")
			}
			a.runFetch(v, dest, p)
			return nil
		}
		a.push(pass)
		return nil
	}
	a.push(in)
}

func (a *app) runFetch(link, dest, pass string) {
	pb := newSilentProgress("downloading", 0)
	t := &taskScreen{name: "Fetching", title: "Downloading", pb: pb}
	a.runTask(t, "Couldn't fetch it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		f, key, err := fetchLink(link, 0, pb)
		if err != nil {
			return outcome{}, err
		}
		defer f.Close()
		var ids []age.Identity
		switch {
		case key != "":
			id, err := age.ParseX25519Identity(key)
			if err != nil {
				return outcome{}, fmt.Errorf("bad key in link: %w", err)
			}
			ids = []age.Identity{id}
		case pass != "":
			_, id, err := passKeys(pass)
			if err != nil {
				return outcome{}, err
			}
			ids = []age.Identity{id}
		}
		a.post(func() { t.title = "Decrypting" })
		pb.Reset("decrypting", 0)
		final, err := openSealed(&progressReader{r: f, pb: pb}, ids, dest, extractOptions{})
		if err != nil {
			return outcome{}, err
		}
		return outcome{title: "Fetched", lines: []string{dim("files  ") + fgB(cleanText(prettyPath(final)))}}, nil
	})
}

func (a *app) flowKeygen() {
	home, _ := os.UserHomeDir()
	m := &menuScreen{name: "New key", intro: []string{
		fgB("What kind of key?"),
		muted("Others lock vaults to your public key; only your private key file opens them."),
	}}
	pick := func(pq bool) func() {
		return func() {
			in := &inputScreen{name: "Save to", label: "Save the private key to",
				value: []rune(prettyPath(uniquePath(filepath.Join(home, ".config", "lockbox", "key.txt")))),
				note:  []string{dim("Saved with owner-only permissions (0600). Back it up somewhere safe.")}}
			in.submit = func(v string) error {
				path := expandHome(strings.TrimSpace(v))
				if path == "" {
					return errors.New("required")
				}
				pub, _, err := generateKeyFile(path, pq, false)
				if err != nil {
					msg, _ := friendlyError(err)
					return errors.New(msg)
				}
				a.push(&resultScreen{name: "Done", ok: true, title: "Key created", lines: []string{
					dim("private  ") + fgB(cleanText(prettyPath(path))),
					dim("public   ") + accent(pub),
					"",
					muted("Share the public key. Others lock to you with:"),
					fg("lockbox lock <path> -r " + clip(pub, 64)),
				}})
				return nil
			}
			a.push(in)
		}
	}
	m.items = []menuItem{
		{'s', "Standard", "X25519, the age default; short public key", false, pick(false)},
		{'p', "Post-quantum", "ML-KEM-768 + X25519 hybrid; long public key", false, pick(true)},
	}
	a.push(m)
}

func (a *app) flowShred() {
	a.push(a.picker("Shred", "What do you want to destroy?", pickAny, func(path string) error {
		plan, err := planShred(path)
		if err != nil {
			return err
		}
		base := filepath.Base(path)
		in := &inputScreen{name: "Confirm", label: "Type " + base + " to confirm"}
		in.intro = []string{
			warnB("This can't be undone."),
			"",
			dim("target  ") + fgB(cleanText(prettyPath(path))),
			dim("size    ") + fg(fmt.Sprintf("%d files · %s · %d overwrite passes", len(plan.files), humanBytes(plan.bytes), cfg.integer("lock.passes"))),
		}
		in.note = []string{
			dim("On SSDs, USB flash and APFS, overwriting can't guarantee every old copy of a block is gone."),
			dim("Data that only ever lived inside a vault is safe either way."),
		}
		in.submit = func(v string) error {
			if v != base {
				return fmt.Errorf("type exactly: %s", base)
			}
			passes := cfg.integer("lock.passes")
			pb := newSilentProgress("shredding", plan.bytes*int64(passes))
			t := &taskScreen{name: "Shredding", title: "Shredding " + cleanText(base), pb: pb}
			a.runTask(t, "Shredding stopped", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
				if err := plan.run(passes, pb); err != nil {
					return outcome{}, err
				}
				return outcome{title: "Shredded", lines: []string{accent(glyph.gone+" ") + fg(cleanText(prettyPath(path))+" is gone.")}}, nil
			})
			return nil
		}
		a.push(in)
		return nil
	}))
}
