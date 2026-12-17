package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"runtime"
)

// clipboardCmds returns the copy and paste commands for this system.
func clipboardCmds() (copyCmd, pasteCmd []string, err error) {
	switch runtime.GOOS {
	case "darwin":
		return []string{"pbcopy"}, []string{"pbpaste"}, nil
	case "windows":
		return []string{"powershell", "-NoProfile", "-Command", "$input | Set-Clipboard"},
			[]string{"powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"}, nil
	}
	have := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	switch {
	case os.Getenv("WAYLAND_DISPLAY") != "" && have("wl-copy"):
		return []string{"wl-copy"}, []string{"wl-paste", "-n"}, nil
	case have("xclip"):
		return []string{"xclip", "-selection", "clipboard"}, []string{"xclip", "-selection", "clipboard", "-o"}, nil
	case have("xsel"):
		return []string{"xsel", "--clipboard", "--input"}, []string{"xsel", "--clipboard", "--output"}, nil
	}
	return nil, nil, withHint(errors.New("no clipboard tool found"), "install wl-clipboard (Wayland) or xclip / xsel (X11)")
}

func clipboardWrite(b []byte) error {
	c, _, err := clipboardCmds()
	if err != nil {
		return err
	}
	cmd := exec.Command(c[0], c[1:]...)
	cmd.Stdin = bytes.NewReader(b)
	return cmd.Run()
}

func clipboardRead() ([]byte, error) {
	_, p, err := clipboardCmds()
	if err != nil {
		return nil, err
	}
	return exec.Command(p[0], p[1:]...).Output()
}

// clipboardClearIf empties the clipboard only if it still holds b, so a
// newer copy by the user isn't clobbered. It reports whether it cleared.
func clipboardClearIf(b []byte) bool {
	cur, err := clipboardRead()
	if err != nil || !bytes.Equal(bytes.TrimRight(cur, "\r\n"), bytes.TrimRight(b, "\r\n")) {
		return false
	}
	return clipboardWrite(nil) == nil
}

// clipValue is what --clip copies: the file with one trailing newline removed,
// so pasting a token doesn't also press Enter.
func clipValue(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}
