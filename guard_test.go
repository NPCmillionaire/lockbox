package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startTestGuard(t *testing.T, root string) (chan error, *guardState) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	c := guardConf{Root: root, Dev: devID(root), Dry: true, MaxTries: 1, Salt: salt, Hash: guardHash("1234", salt), Token: "tok"}
	done := make(chan error, 1)
	go func() { done <- guardDaemon(c) }()
	for i := 0; i < 100; i++ {
		if s, err := readGuardState(); err == nil && guardAlive(s) {
			return done, s
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("guard didn't start")
	return nil, nil
}

func TestGuardIgnoresRequestsWithoutToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	root := t.TempDir()
	done, s := startTestGuard(t, root)

	// Wrong-PIN attempts from something that doesn't know the token must not
	// count, even though MaxTries is 1.
	for _, msg := range []string{"DISARM 0000", "DISARM nottok 0000", "STATUS"} {
		r, _ := guardCall(s, msg)
		if r != "" {
			t.Fatalf("%q answered %q without the token", msg, r)
		}
	}
	select {
	case err := <-done:
		t.Fatalf("guard fired from untokened requests: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if r, _ := guardCall(s, "DISARM tok 1234"); r != "OK" {
		t.Fatalf("disarm with token: %q", r)
	}
	if err := <-done; err != nil {
		t.Fatalf("disarm: %v", err)
	}

	// With the token, a wrong PIN does count.
	done, s = startTestGuard(t, root)
	guardCall(s, "DISARM tok 9999")
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "wrong PINs") {
			t.Fatalf("expected trigger, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wrong PIN with token didn't trigger")
	}
}

func TestGuardDriveGoneIsDebounced(t *testing.T) {
	root := filepath.Join(t.TempDir(), "USB")
	must(t, os.Mkdir(root, 0o755))
	g := &guardCfg{root: root, dev: devID(root)}
	if g.driveGone() {
		t.Fatal("present drive reported gone")
	}
	must(t, os.Remove(root))
	for i := 1; i < guardMisses; i++ {
		if g.driveGone() {
			t.Fatalf("fired after %d miss(es)", i)
		}
	}
	if !g.driveGone() {
		t.Fatal("missing drive never reported gone")
	}
	// A blip that recovers resets the count.
	must(t, os.Mkdir(root, 0o755))
	g = &guardCfg{root: root, dev: devID(root)}
	g.misses = guardMisses - 1
	if g.driveGone() || g.misses != 0 {
		t.Fatal("recovery didn't reset the miss count")
	}
}

func TestGuardSoftTriggerLeavesSessions(t *testing.T) {
	g := &guardCfg{dry: true, wipe: []string{"/nowhere/x"}, poweroff: true}
	soft := strings.Join(g.destruct(true), "\n")
	if strings.Contains(soft, "session") || strings.Contains(soft, "shred") || strings.Contains(soft, "power") {
		t.Fatalf("soft trigger did too much:\n%s", soft)
	}
	hard := strings.Join(g.destruct(false), "\n")
	if !strings.Contains(hard, "shred /nowhere/x") || !strings.Contains(hard, "power off") {
		t.Fatalf("hard trigger missing steps:\n%s", hard)
	}
}
