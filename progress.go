package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// progressBar tracks bytes processed. In the CLI it draws a throttled bar on
// stderr when stderr is a terminal; in the TUI (silent) the screen polls it.
type progressBar struct {
	mu      sync.Mutex
	label   string
	total   int64
	current int64
	start   time.Time
	last    time.Time
	draw    bool
	drawn   bool
	frame   int
}

func newProgress(label string, total int64) *progressBar {
	return &progressBar{
		label: label,
		total: total,
		start: time.Now(),
		draw:  term.IsTerminal(int(os.Stderr.Fd())),
	}
}

// newSilentProgress counts without drawing (for the TUI).
func newSilentProgress(label string, total int64) *progressBar {
	return &progressBar{label: label, total: total, start: time.Now()}
}

func (p *progressBar) Add(n int64) {
	if p == nil || n <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current += n
	if !p.draw {
		return
	}
	now := time.Now()
	if !p.drawn || now.Sub(p.last) >= 80*time.Millisecond {
		p.last = now
		p.renderLocked(now)
	}
}

func (p *progressBar) SetTotal(n int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.total = n
	p.mu.Unlock()
}

// Reset starts a new phase with a new label and total.
func (p *progressBar) Reset(label string, total int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.label, p.total, p.current, p.start = label, total, 0, time.Now()
	p.mu.Unlock()
}

func (p *progressBar) Snapshot() (label string, cur, total int64, elapsed time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.label, p.current, p.total, time.Since(p.start)
}

func (p *progressBar) renderLocked(now time.Time) {
	w, _, err := term.GetSize(int(os.Stderr.Fd()))
	if err != nil || w <= 0 {
		w = 80
	}
	p.frame++
	line := progressLine(pe, p.label, p.current, p.total, now.Sub(p.start), w-1, p.frame)
	fmt.Fprint(os.Stderr, "\r\x1b[K"+line)
	p.drawn = true
}

func (p *progressBar) Finish() {
	if p == nil || !p.draw {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drawn {
		fmt.Fprint(os.Stderr, "\r\x1b[K")
		p.drawn = false
	}
}

// progressLine renders "label ━━━━━──── 42%  1.2 MiB / 3.0 MiB · 9.1 MiB/s"
// into at most width visible columns.
func progressLine(p painter, label string, cur, total int64, elapsed time.Duration, width, frame int) string {
	rate := ""
	if s := elapsed.Seconds(); s > 0.2 && cur > 0 {
		rate = " · " + humanBytes(int64(float64(cur)/s)) + "/s"
	}
	if total <= 0 {
		spin := spinnerFrames[frame%len(spinnerFrames)]
		return fmt.Sprintf("%s %s  %s", p.paint(sAccent, spin), label, p.paint(sDim, humanBytes(cur)+rate))
	}
	frac := min(1, float64(cur)/float64(total))
	stats := fmt.Sprintf("%3d%%  %s / %s%s", int(frac*100), humanBytes(cur), humanBytes(total), rate)
	barW := width - len(label) - visibleLen(stats) - 4
	barW = min(max(barW, 0), 32)
	return fmt.Sprintf("%s %s %s", label, renderBar(p, barW, frac), p.paint(sDim, stats))
}

func renderBar(p painter, width int, frac float64) string {
	if width <= 0 {
		return ""
	}
	filled := int(frac * float64(width))
	return p.paint(sAccent, strings.Repeat(glyph.fill, filled)) + p.paint(sTrack, strings.Repeat(glyph.fill, width-filled))
}

// visibleLen counts runes outside ANSI escape sequences.
func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			if (r >= '@' && r <= '~') && r != '[' {
				esc = false
			}
		case r == '\x1b':
			esc = true
		default:
			n++
		}
	}
	return n
}

type progressReader struct {
	r  io.Reader
	pb *progressBar
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 && pr.pb != nil {
		pr.pb.Add(int64(n))
	}
	return n, err
}

type progressWriter struct {
	w  io.Writer
	pb *progressBar
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	n, err := pw.w.Write(p)
	if n > 0 && pw.pb != nil {
		pw.pb.Add(int64(n))
	}
	return n, err
}

// measureTree returns the total regular-file bytes under root (respecting
// archiveOptions) so progress bars can display a percentage.
func measureTree(root string, opts archiveOptions) int64 {
	var total int64
	_ = walkSource(root, opts, func(_ string, _ string, info os.FileInfo) error {
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}
