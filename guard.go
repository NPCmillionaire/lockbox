package main

// Guard (usbkill-style dead-man's switch): plug in the USB stick, arm the
// guard, and if the stick is removed (pulled, ejected, or swapped for another)
// lockbox immediately destroys what it can on THIS computer: open vault
// sessions (decrypted temp folders), the clipboard, any --wipe paths, and
// optionally powers the machine off. It cannot touch the stick itself once the
// stick is gone.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type guardCfg struct {
	root     string
	dev      uint64
	wipe     []string
	poweroff bool
	dry      bool
}

// driveGone reports whether the armed drive has disappeared or been replaced.
func (g *guardCfg) driveGone() bool {
	if _, err := os.ReadDir(g.root); err != nil {
		return true
	}
	return g.dev != 0 && devID(g.root) != g.dev
}

func sessionDirs() []string {
	var out []string
	for _, base := range []string{os.TempDir(), "/dev/shm"} {
		m, _ := filepath.Glob(filepath.Join(base, "lockbox-open-*"))
		out = append(out, m...)
	}
	return out
}

// destruct runs the response. Fast steps first; every step is best effort.
func (g *guardCfg) destruct() []string {
	var log []string
	note := func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }
	say := func(what string, fn func() error) {
		if g.dry {
			note("would: %s", what)
			return
		}
		if err := fn(); err != nil {
			note("FAILED %s: %v", what, err)
		} else {
			note("done: %s", what)
		}
	}
	say("clear clipboard", func() error { return clipboardWrite([]byte{}) })
	for _, d := range sessionDirs() {
		d := d
		say("destroy open session "+d, func() error { return shredNow(d) })
	}
	for _, w := range g.wipe {
		w := w
		say("shred "+w, func() error { return shredNow(w) })
	}
	if g.poweroff {
		say("power off", powerOff)
	}
	return log
}

// shredNow removes quickly: rename out of sight, then overwrite once.
func shredNow(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return nil
	}
	plan, err := planShred(path)
	if err != nil {
		return err
	}
	return plan.run(1, nil)
}

func powerOff() error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("shutdown", "/s", "/t", "0").Run()
	case "darwin":
		return exec.Command("shutdown", "-h", "now").Run()
	}
	if err := exec.Command("systemctl", "poweroff").Run(); err != nil {
		return exec.Command("shutdown", "-h", "now").Run()
	}
	return nil
}

func cmdGuard(args []string) error {
	if len(args) == 0 || args[0] != "arm" {
		_, err := parse(newFlags("guard"), []string{"-h"}, 0)
		return err
	}
	fs := newFlags("guard")
	var wipe stringSlice
	fs.Var(&wipe, "wipe", "also shred this `path` on trigger (repeatable)")
	poweroff := fs.Bool("poweroff", false, "power the computer off on trigger (may need admin rights)")
	dry := fs.Bool("test", false, "dry run: report what would happen, change nothing")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parse(fs, args[1:], 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	g := &guardCfg{root: root, dev: devID(root), poweroff: *poweroff, dry: *dry}
	for _, w := range wipe {
		abs, err := filepath.Abs(w)
		if err != nil {
			return err
		}
		if err := refuseDangerous(abs); err != nil {
			return err
		}
		g.wipe = append(g.wipe, abs)
	}
	if _, err := os.ReadDir(root); err != nil {
		return err
	}
	stepf("guard on %s: if it is removed or swapped, this computer will:", em(driveName(root)))
	fmt.Fprintf(os.Stderr, "    - clear the clipboard\n    - destroy %d open vault session(s) (decrypted temp folders)\n", len(sessionDirs()))
	for _, w := range g.wipe {
		fmt.Fprintf(os.Stderr, "    - shred %s\n", w)
	}
	if g.poweroff {
		fmt.Fprintf(os.Stderr, "    - power off\n")
	}
	hintf("it can't erase the stick itself once it's gone. Keep the secrets encrypted on it (vault/stash).")
	hintf("this watches while lockbox is running here; killing the process or cutting power defeats it")
	if !*yes && !*dry && !askYesNo("Arm it?") {
		return errors.New("not armed")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	okf("armed. Ctrl-C disarms. Watching %s", em(root))
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-sig:
			okf("disarmed")
			return nil
		case <-t.C:
			if g.driveGone() {
				for _, l := range g.destruct() {
					fmt.Fprintln(os.Stderr, "  "+l)
				}
				return errors.New("drive removed: guard triggered")
			}
		}
	}
}
