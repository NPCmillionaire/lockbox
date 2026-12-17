package main

// Guard (usbkill-style dead-man's switch).
//
//	lockbox guard arm USB      plug in the stick, set a disarm PIN; runs in the background
//	lockbox guard status       is it armed? did it fire?
//	lockbox guard disarm       enter the PIN to stand down
//
// While armed, if the stick is removed or swapped (or, with --new-drives, any
// other drive appears; or the wrong PIN is entered too many times) lockbox
// destroys what it can on THIS computer: open vault sessions (decrypted temp
// folders), the clipboard, any --wipe paths, and optionally powers off. A
// plain kill (SIGINT/SIGTERM) does the soft part only (clipboard + sessions)
// so normal shutdowns never shred your --wipe paths. SIGKILL and power loss
// can't be caught. It cannot touch the stick itself once the stick is gone.
//
// The daemon holds only a scrypt hash of the PIN, in memory. It listens on
// 127.0.0.1 for disarm requests.

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

// guardConf is what the background daemon is started with (via stdin).
type guardConf struct {
	Root      string
	Dev       uint64
	Wipe      []string
	Poweroff  bool
	Dry       bool
	NewDrives bool
	MaxTries  int
	Salt      []byte
	Hash      []byte
	Token     string // shared secret so only this user's lockbox can talk to the daemon
}

// guardState lives in the config dir so status/disarm can find the daemon.
type guardState struct {
	Pid       int
	Port      int
	Root      string
	Started   time.Time
	Triggered bool
	Reason    string
	At        time.Time
	Result    []string
	Token     string
}

type guardCfg struct {
	root     string
	dev      uint64
	wipe     []string
	poweroff bool
	dry      bool
	misses   int // consecutive checks that couldn't see the drive
}

// guardMisses is how many consecutive 100ms checks must fail before the drive
// counts as gone, so a momentary I/O hiccup can't fire the destructive path.
const guardMisses = 3

func guardStatePath() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	d = filepath.Join(d, "lockbox")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(d, "guard.json"), nil
}

func readGuardState() (*guardState, error) {
	p, err := guardStatePath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var s guardState
	return &s, json.Unmarshal(b, &s)
}

func writeGuardState(s *guardState) error {
	p, err := guardStatePath()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return os.WriteFile(p, b, 0o600)
}

func removeGuardState() {
	if p, err := guardStatePath(); err == nil {
		os.Remove(p)
	}
}

// guardAlive reports whether the daemon recorded in s answers.
func guardAlive(s *guardState) bool {
	if s == nil || s.Port == 0 || s.Triggered {
		return false
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port), 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func guardHash(pin string, salt []byte) []byte {
	h, _ := scrypt.Key([]byte(pin), salt, 1<<15, 8, 1, 32)
	return h
}

func readPIN(prompt string, confirmPin bool) (string, error) {
	if p := os.Getenv("LOCKBOX_GUARD_PIN"); p != "" {
		return p, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", withHint(errors.New("no terminal to read the PIN from"), "set LOCKBOX_GUARD_PIN for non-interactive use")
	}
	fmt.Fprint(os.Stderr, pe.paint(sAccent, "› ")+prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if confirmPin {
		if len(p) < 4 {
			return "", errors.New("the disarm PIN must be at least 4 characters")
		}
		fmt.Fprint(os.Stderr, pe.paint(sAccent, "› ")+"Confirm PIN: ")
		p2, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(p) != string(p2) {
			return "", errors.New("PINs don't match; nothing was armed")
		}
	}
	return string(p), nil
}

// ---- the response ----

// driveGone reports whether the armed drive has disappeared or been replaced,
// consistently for guardMisses checks in a row.
func (g *guardCfg) driveGone() bool {
	_, err := os.Stat(g.root)
	if err == nil && (g.dev == 0 || devID(g.root) == g.dev) {
		g.misses = 0
		return false
	}
	g.misses++
	return g.misses >= guardMisses
}

func sessionDirs() []string {
	var out []string
	for _, base := range []string{os.TempDir(), "/dev/shm"} {
		m, _ := filepath.Glob(filepath.Join(base, "lockbox-open-*"))
		out = append(out, m...)
	}
	return out
}

// destruct runs the response. soft (a plain kill, e.g. logout or shutdown)
// only clears the clipboard: open `lockbox open` sessions handle that signal
// themselves by re-locking, and shredding them underneath a save in progress
// could corrupt the vault being written.
func (g *guardCfg) destruct(soft bool) []string {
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
	if !soft {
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
	}
	return log
}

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

// ---- daemon ----

func driveNames() map[string]bool {
	m := map[string]bool{}
	for _, d := range listDrives() {
		m[d.path] = true
	}
	return m
}

// guardDaemon runs until disarmed or triggered.
func guardDaemon(c guardConf) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	st := &guardState{Pid: os.Getpid(), Port: ln.Addr().(*net.TCPAddr).Port, Root: c.Root, Started: time.Now(), Token: c.Token}
	if err := writeGuardState(st); err != nil {
		return err
	}
	g := &guardCfg{root: c.Root, dev: c.Dev, wipe: c.Wipe, poweroff: c.Poweroff, dry: c.Dry}
	known := driveNames()

	reasons := make(chan string, 8)
	var mu sync.Mutex
	tries := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				line, _ := bufio.NewReader(conn).ReadString('\n')
				line = strings.TrimRight(line, "\r\n")
				// Every request carries the token from the 0600 state file.
				// Anything else (another user, a stray connection) is ignored
				// and never counts as a wrong PIN, so it can't trigger the guard.
				verb, rest, _ := strings.Cut(line, " ")
				tok, arg, _ := strings.Cut(rest, " ")
				if c.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(c.Token)) != 1 {
					return
				}
				switch verb {
				case "STATUS":
					fmt.Fprintf(conn, "OK armed %s\n", c.Root)
				case "DISARM":
					pin := arg
					if subtle.ConstantTimeCompare(guardHash(pin, c.Salt), c.Hash) == 1 {
						fmt.Fprintln(conn, "OK")
						reasons <- "disarm"
						return
					}
					mu.Lock()
					tries++
					left := c.MaxTries - tries
					mu.Unlock()
					fmt.Fprintf(conn, "BAD %d\n", max(left, 0))
					if left <= 0 {
						reasons <- "too many wrong PINs"
					}
				}
			}(conn)
		}
	}()

	sig := make(chan os.Signal, 4)
	signal.Ignore(syscall.SIGHUP)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		var reason string
		select {
		case reason = <-reasons:
		case <-sig:
			reason = "signal"
		case <-t.C:
			switch {
			case g.driveGone():
				reason = "drive removed"
			case c.NewDrives && newDrive(known):
				reason = "new drive appeared"
			default:
				continue
			}
		}
		if reason == "disarm" {
			ln.Close()
			removeGuardState()
			return nil
		}
		log := g.destruct(reason == "signal")
		ln.Close()
		st.Triggered, st.Reason, st.At, st.Result = true, reason, time.Now(), log
		writeGuardState(st)
		return fmt.Errorf("guard triggered: %s", reason)
	}
}

func newDrive(known map[string]bool) bool {
	for p := range driveNames() {
		if !known[p] {
			return true
		}
	}
	return false
}

// ---- CLI ----

func guardCall(s *guardState, msg string) (string, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintln(c, msg)
	r, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(r), err
}

func cmdGuard(args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "arm":
		return guardArmCmd(args)
	case "disarm":
		return guardDisarmCmd(args)
	case "status":
		return guardStatusCmd()
	case "__daemon":
		var c guardConf
		if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil {
			return err
		}
		return guardDaemon(c)
	}
	_, err := parse(newFlags("guard"), []string{"-h"}, 0)
	return err
}

func guardArmCmd(args []string) error {
	fs := newFlags("guard")
	var wipe stringSlice
	fs.Var(&wipe, "wipe", "also shred this `path` on trigger (repeatable)")
	poweroff := fs.Bool("poweroff", false, "power the computer off on trigger (may need admin rights)")
	newDrives := fs.Bool("new-drives", false, "also trigger when any other drive is plugged in (usbkill style)")
	tries := fs.Int("max-tries", 3, "wrong PINs allowed before it triggers")
	fg := fs.Bool("foreground", false, "run in this terminal instead of the background")
	dry := fs.Bool("test", false, "dry run: report what would happen, destroy nothing")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	if s, _ := readGuardState(); s != nil {
		if guardAlive(s) {
			return withHint(fmt.Errorf("a guard is already armed on %s", s.Root), "disarm it first: lockbox guard disarm")
		}
		removeGuardState() // stale or already fired
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	if _, err := os.ReadDir(root); err != nil {
		return err
	}
	c := guardConf{Root: root, Dev: devID(root), Poweroff: *poweroff, Dry: *dry, NewDrives: *newDrives, MaxTries: max(*tries, 1)}
	for _, w := range wipe {
		abs, err := filepath.Abs(w)
		if err != nil {
			return err
		}
		if err := refuseDangerous(abs); err != nil {
			return err
		}
		c.Wipe = append(c.Wipe, abs)
	}
	stepf("guard on %s: if it's removed or swapped, this computer will:", em(driveName(root)))
	fmt.Fprintf(os.Stderr, "    - clear the clipboard\n    - destroy open vault sessions (decrypted temp folders)\n")
	for _, w := range c.Wipe {
		fmt.Fprintf(os.Stderr, "    - shred %s\n", w)
	}
	if c.Poweroff {
		fmt.Fprintf(os.Stderr, "    - power off\n")
	}
	if c.NewDrives {
		fmt.Fprintf(os.Stderr, "    - ...and the same if ANY other drive is plugged in\n")
	}
	fmt.Fprintf(os.Stderr, "    - same if the wrong PIN is entered %d times\n", c.MaxTries)
	hintf("it can't erase the stick itself once it's gone; keep secrets encrypted on it (vault/stash)")
	hintf("a plain kill (logout, shutdown) only clears the clipboard; SIGKILL or power loss defeats the guard")
	if !*yes && !*dry && !askYesNo("Arm it?") {
		return errors.New("not armed")
	}
	pin, err := readPIN("Disarm PIN: ", true)
	if err != nil {
		return err
	}
	c.Salt = make([]byte, 16)
	rand.Read(c.Salt)
	c.Hash = guardHash(pin, c.Salt)
	tok := make([]byte, 24)
	rand.Read(tok)
	c.Token = hex.EncodeToString(tok)

	if *fg {
		okf("armed in the foreground. Disarm from another terminal: lockbox guard disarm")
		return guardDaemon(c)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "guard", "__daemon")
	detach(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	json.NewEncoder(in).Encode(c)
	in.Close()
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		if s, err := readGuardState(); err == nil && s.Pid == cmd.Process.Pid && guardAlive(s) {
			cmd.Process.Release()
			okf("armed in the background (pid %d). Watching %s", s.Pid, em(root))
			hintf("stand down with: lockbox guard disarm      check with: lockbox guard status")
			return nil
		}
	}
	return errors.New("the guard didn't start; nothing is armed")
}

func guardDisarmCmd(args []string) error {
	s, err := readGuardState()
	if err != nil {
		return errors.New("no guard is armed")
	}
	if s.Triggered {
		removeGuardState()
		okf("cleared the record of the last trigger")
		return nil
	}
	if !guardAlive(s) {
		removeGuardState()
		return errors.New("no guard is running (cleared stale state)")
	}
	pin, err := readPIN("Disarm PIN: ", false)
	if err != nil {
		return err
	}
	r, err := guardCall(s, "DISARM "+s.Token+" "+pin)
	if err != nil && r == "" {
		return err
	}
	switch {
	case r == "OK":
		okf("disarmed")
		return nil
	case strings.HasPrefix(r, "BAD"):
		return fmt.Errorf("wrong PIN (%s tries left before it triggers)", strings.TrimSpace(strings.TrimPrefix(r, "BAD")))
	}
	return fmt.Errorf("unexpected reply %q", r)
}

func guardStatusCmd() error {
	s, err := readGuardState()
	if err != nil {
		fmt.Println("not armed")
		return nil
	}
	if s.Triggered {
		warnf("TRIGGERED at %s: %s (drive %s)", s.At.Format(time.RFC1123), s.Reason, s.Root)
		for _, l := range s.Result {
			fmt.Println("  " + l)
		}
		hintf("clear this record with: lockbox guard disarm")
		return nil
	}
	if guardAlive(s) {
		okf("armed on %s since %s (pid %d)", em(s.Root), s.Started.Format(time.RFC1123), s.Pid)
		return nil
	}
	removeGuardState()
	fmt.Println("not armed (cleared stale state)")
	return nil
}
