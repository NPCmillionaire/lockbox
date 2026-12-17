package main

// App screens for edit sessions, drives, and changing vaults from Peek.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ---- edit sessions ----

func (a *app) flowEdit() {
	a.push(a.picker("Edit", "Which vault do you want to edit?", pickVault, func(vault string) error {
		a.unlockStep("Edit", vault, func(c *creds) {
			recips, verify, err := relockKeys(c, nil, nil)
			if err != nil {
				msg, hint := friendlyError(err)
				a.say(strings.TrimSpace(msg + " " + hint))
				return
			}
			pb := newSilentProgress("unlocking", fileSize(vault))
			t := &taskScreen{name: "Edit", title: "Unlocking into a private folder", pb: pb}
			a.runTask(t, "Couldn't open it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
				s, err := startSession(vault, c.ids, recips, verify, pb)
				if err != nil {
					return outcome{}, err
				}
				a.post(func() { a.stack = a.stack[:1]; a.push(&sessionScreen{s: s}) })
				return outcome{}, nil
			})
		})
		return nil
	}))
}

type sessionScreen struct {
	s       *editSession
	discard bool // d pressed once
}

func (ss *sessionScreen) crumb() string { return "Editing" }
func (ss *sessionScreen) help() string {
	if ss.discard {
		return warn("press d again to throw away your changes")
	}
	return keyHelp("enter", "save & re-lock", "o", "open folder", "c", "copy path", "d", "discard")
}

func (ss *sessionScreen) view(a *app, w, h int) []string {
	s := ss.s
	out := []string{
		accent(glyph.twin+" ") + fgB(cleanText(filepath.Base(s.vault))) + muted(" is open for editing"),
		"",
		dim("files   ") + fg(clipLeft(cleanText(s.root), max(10, w-10))),
		dim("where   ") + muted(s.where()),
		"",
		muted("Edit the files with any app. When you're done, come back and press ") + fgB("enter") + muted(":"),
		muted("lockbox re-locks only if something changed, then shreds this copy."),
	}
	if !s.inMemory {
		out = append(out, "", dim("Tip: plaintext is on disk until you finish, so don't leave it open longer than needed."))
	}
	return out
}

func (ss *sessionScreen) key(a *app, k keyEv) {
	if !(k.k == kRune && k.r == 'd') {
		ss.discard = false
	}
	s := ss.s
	switch {
	case k.k == kEnter:
		pb := newSilentProgress("re-locking", 0)
		t := &taskScreen{name: "Saving", title: "Checking for changes", pb: pb}
		a.runTask(t, "Couldn't save", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
			out, changed, err := s.save(pb)
			if err != nil {
				return outcome{}, fmt.Errorf("%w (your edits are still in %s)", err, s.root)
			}
			name := fgB(cleanText(prettyPath(out)))
			switch {
			case !changed:
				return outcome{title: "No changes", lines: []string{muted("The vault is unchanged."), accent(glyph.gone+" ") + muted("temp copy shredded")}}, nil
			case out != s.vault:
				return outcome{title: "Saved separately", lines: []string{
					warn("The vault changed while you were editing, so your version was saved as"),
					accent(glyph.vault+" ") + name,
					accent(glyph.gone+" ") + muted("temp copy shredded"),
				}}, nil
			}
			return outcome{title: "Re-locked", lines: []string{
				accent(glyph.vault+" ") + name + dim("  verified"),
				accent(glyph.gone+" ") + muted("temp copy shredded"),
			}}, nil
		})
	case k.k == kRune && k.r == 'o':
		if err := openInFileManager(s.root); err != nil {
			a.say("Couldn't open a file manager: " + err.Error())
		}
	case k.k == kRune && k.r == 'c':
		a.copyText(s.root)
	case k.k == kRune && k.r == 'd':
		if !ss.discard {
			ss.discard = true
			return
		}
		t := &taskScreen{name: "Discarding", title: "Shredding the temp copy"}
		a.runTask(t, "Couldn't clean up", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
			if err := s.wipe(); err != nil {
				return outcome{}, err
			}
			return outcome{title: "Changes discarded", lines: []string{muted("The vault is unchanged."), accent(glyph.gone+" ") + muted("temp copy shredded")}}, nil
		})
	case k.k == kEsc:
		a.say("Press enter to save and re-lock, or d twice to discard.")
	}
}

// ---- add / remove from Peek ----

func (a *app) peekAdd(s *peekScreen) {
	recips, verify, err := relockKeys(s.creds, nil, nil)
	if err != nil {
		msg, _ := friendlyError(err)
		a.say(msg)
		return
	}
	dir := ""
	if e := s.entries[s.sel]; strings.HasSuffix(e.Name, "/") && s.sel > 0 {
		_, rest, _ := strings.Cut(strings.TrimSuffix(e.Name, "/"), "/")
		dir = rest
	}
	target := "the top of the vault"
	if dir != "" {
		target = dir + "/"
	}
	in := &inputScreen{name: "Add", label: "File or folder to add", placeholder: "~/Documents/new.pdf",
		intro: []string{fgB("Add to " + cleanText(filepath.Base(s.vault))), muted("goes into " + target + " · same names are replaced")},
		note:  []string{dim("Paths are relative to " + prettyPath(a.cwd) + ". The original stays on disk; shred it afterwards if needed.")}}
	in.submit = func(v string) error {
		v = expandHome(strings.TrimSpace(v))
		if v == "" {
			return errors.New("enter a path")
		}
		if !filepath.IsAbs(v) {
			v = filepath.Join(a.cwd, v)
		}
		if _, err := os.Lstat(v); err != nil {
			return errors.New("no such file or folder")
		}
		pb := newSilentProgress("adding", measureTree(v, archiveOptions{}))
		t := &taskScreen{name: "Adding", title: "Adding " + cleanText(filepath.Base(v)), pb: pb}
		a.runTask(t, "Couldn't add it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
			if _, err := addToVault(s.vault, s.creds, recips, verify, []string{v}, dir, pb); err != nil {
				return outcome{}, err
			}
			return a.reloadPeek(s, "Added "+filepath.Base(v))
		})
		return nil
	}
	a.push(in)
}

func (a *app) peekRemove(s *peekScreen, name string) {
	recips, verify, err := relockKeys(s.creds, nil, nil)
	if err != nil {
		msg, _ := friendlyError(err)
		a.say(msg)
		return
	}
	_, rel, _ := strings.Cut(name, "/")
	t := &taskScreen{name: "Removing", title: "Removing " + cleanText(rel)}
	a.runTask(t, "Couldn't remove it", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		if _, err := removeFromVault(s.vault, s.creds, recips, verify, []string{rel}); err != nil {
			return outcome{}, err
		}
		return a.reloadPeek(s, "Removed "+rel)
	})
}

// reloadPeek re-reads the vault after a change and swaps in a fresh browser.
func (a *app) reloadPeek(old *peekScreen, msg string) (outcome, error) {
	f, err := os.Open(old.vault)
	if err != nil {
		return outcome{}, err
	}
	defer f.Close()
	entries, data, err := previewVault(f, old.creds.ids)
	if err != nil {
		return outcome{}, err
	}
	a.post(func() {
		for k, b := range old.data {
			clear(b)
			delete(old.data, k)
		}
		p := newPeek(old.vault, old.creds, entries, data)
		p.sel = min(old.sel, len(entries)-1)
		a.stack = a.stack[:1]
		a.push(p)
		a.say(msg + " · re-locked and verified")
	})
	return outcome{}, nil
}

// ---- drives ----

func (a *app) flowDrive() {
	m := &menuScreen{name: "Drive", intro: []string{fgB("Which drive?"), muted("Seal its contents into a vault, add the unlock kit, or both.")}}
	keys := "123456789"
	for i, d := range listDrives() {
		d := d
		hot := rune(0)
		if i < len(keys) {
			hot = rune(keys[i])
		}
		st := inspectDrive(d.path)
		desc := fmt.Sprintf("%s free · %s", humanBytes(int64(d.free)), st.summary())
		m.items = append(m.items, menuItem{hot, cleanText(d.name), desc, false, func() { a.driveForm(d.path) }})
	}
	m.items = append(m.items, menuItem{'f', "Choose a folder…", "any folder works, e.g. a mounted SD card", false, func() {
		a.push(a.picker("Drive", "Pick the drive's top folder (tab to choose)", pickAny, func(p string) error {
			if st, err := os.Stat(p); err != nil || !st.IsDir() {
				return errors.New("pick a folder")
			}
			if err := checkDriveRoot(p); err != nil {
				return err
			}
			a.driveForm(p)
			return nil
		}))
	}})
	if len(m.items) == 1 {
		m.intro = append(m.intro, "", dim("No external drives found. Plug one in and come back, or pick a folder."))
	}
	a.push(m)
}

func (a *app) driveForm(root string) {
	if err := checkDriveRoot(root); err != nil {
		a.say(err.Error())
		return
	}
	st := inspectDrive(root)
	free, total := diskSpace(root)
	seal := st.loose > 0
	keep := false
	kit := len(st.kit) == 0
	f := &formScreen{name: "Drive", title: cleanText(driveName(root))}
	f.rows = []formRow{
		{"location", fg(cleanText(prettyPath(root)))},
		{"space", fg(fmt.Sprintf("%s free of %s", humanBytes(int64(free)), humanBytes(int64(total))))},
		{"now", muted(st.summary())},
	}
	if st.loose > 0 {
		f.rows = append(f.rows, formRow{"unsealed", warn(fmt.Sprintf("%d item%s · %s", st.loose, plural(st.loose), humanBytes(st.looseBytes)))})
	}
	f.note = []string{dim("Sealing skips system files, existing vaults and the kit folder.")}
	f.opts = []formOpt{
		{label: "Seal contents into one vault", toggle: &seal},
		{label: "Keep the originals (otherwise they're shredded)", toggle: &keep, danger: false},
		{label: "Install the unlock kit (lockbox for macOS, Linux, Windows)", toggle: &kit},
		{label: "Continue", action: func() {
			switch {
			case !seal && !kit:
				a.say("Pick at least one: seal, or install the kit.")
			case !seal:
				a.runDrive(root, nil, lockMethod{}, false, false, true)
			case st.loose == 0:
				a.say("Nothing to seal here; untick it, or add some files first.")
			default:
				a.chooseMethod("Drive", "How should the drive vault be locked?", func(m lockMethod) {
					keepNow := keep
					if m.recipient != "" && !keep {
						keepNow = true
						a.say("Public-key vaults can't be test-opened here, so the originals will be kept.")
					}
					a.confirmDrive(root, m, keepNow, kit)
				})
			}
		}},
	}
	f.sel = 3
	a.push(f)
}

func (a *app) confirmDrive(root string, m lockMethod, keep, kit bool) {
	plan, err := planDrive(root, "")
	if err != nil {
		a.say(err.Error())
		return
	}
	name := driveName(root)
	passes := cfg.integer("lock.passes")
	in := &inputScreen{name: "Confirm", label: "Type " + name + " to confirm"}
	what := fmt.Sprintf("seal, then shred the originals (%d pass%s)", passes, map[bool]string{true: "", false: "es"}[passes == 1])
	if keep {
		what = "seal and keep the originals"
	}
	in.intro = []string{
		fgB("Seal " + name),
		"",
		dim("files   ") + fg(fmt.Sprintf("%d files · %s", plan.files, humanBytes(plan.bytes))),
		dim("into    ") + fg(filepath.Base(plan.vault)),
		dim("lock    ") + fg(m.describe()),
		dim("then    ") + fg(what),
	}
	if kit {
		in.intro = append(in.intro, dim("kit     ")+fg("install the unlock kit"))
	}
	if !keep {
		in.note = []string{
			dim("Flash drives can keep old copies of blocks. For long-held secrets: copy the vault off,"),
			dim("reformat the drive, and copy it back."),
		}
	}
	in.submit = func(v string) error {
		if v != name {
			return fmt.Errorf("type exactly: %s", name)
		}
		a.runDrive(root, plan, m, true, keep, kit)
		return nil
	}
	a.push(in)
}

func (a *app) runDrive(root string, plan *drivePlan, m lockMethod, seal, keep, kit bool) {
	pb := newSilentProgress("", 0)
	t := &taskScreen{name: "Working", title: "Preparing", pb: pb}
	a.runTask(t, "Drive setup stopped", false, func(ctx context.Context, t *taskScreen) (outcome, error) {
		step := func(s string) { a.post(func() { t.title = s }) }
		var lines []string
		if seal {
			recips, verify, err := m.keys()
			if err != nil {
				return outcome{}, err
			}
			passes := cfg.integer("lock.passes")
			if err := sealDrive(plan, recips, verify, !keep, passes, pb, step); err != nil {
				return outcome{}, err
			}
			lines = append(lines, accent(glyph.vault+" ")+fgB(cleanText(filepath.Base(plan.vault)))+dim("  "+humanBytes(fileSize(plan.vault))+" · verified"))
			if keep {
				lines = append(lines, warn(glyph.twin+" ")+muted("originals kept"))
			} else {
				lines = append(lines, accent(glyph.gone+" ")+muted("originals shredded"))
			}
		}
		if kit {
			installed, notes, err := installKit(root, false, pb, step)
			if err != nil {
				return outcome{}, err
			}
			lines = append(lines, accent(glyph.ok+" ")+fg(fmt.Sprintf("unlock kit · %d builds", len(installed))))
			for _, n := range notes {
				lines = append(lines, warn(glyph.warn+" ")+muted(n))
			}
		}
		return outcome{title: "Drive ready", lines: lines}, nil
	})
}
