package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/term"
)

// progressBar renders a throttled single-line progress indicator on stderr
// when stderr is an interactive terminal. When stderr is piped/redirected,
// it is a silent no-op.
type progressBar struct {
	mu      sync.Mutex
	label   string
	total   int64
	current int64
	start   time.Time
	last    time.Time
	tty     bool
	drawn   bool
}

func newProgress(label string, total int64) *progressBar {
	return &progressBar{
		label: label,
		total: total,
		start: time.Now(),
		tty:   term.IsTerminal(int(os.Stderr.Fd())),
	}
}

func (p *progressBar) Add(n int64) {
	if !p.tty || n <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current += n
	now := time.Now()
	if !p.drawn || now.Sub(p.last) >= 100*time.Millisecond {
		p.last = now
		p.renderLocked(now)
	}
}

func (p *progressBar) renderLocked(now time.Time) {
	elapsed := now.Sub(p.start).Seconds()
	rate := ""
	if elapsed > 0.05 {
		rate = fmt.Sprintf(" %s/s", humanBytes(int64(float64(p.current)/elapsed)))
	}
	if p.total > 0 {
		pct := min(100, int(float64(p.current)*100/float64(p.total)))
		fmt.Fprintf(os.Stderr, "\r\033[K%s: %s / %s (%d%%)%s",
			p.label, humanBytes(p.current), humanBytes(p.total), pct, rate)
	} else {
		fmt.Fprintf(os.Stderr, "\r\033[K%s: %s%s", p.label, humanBytes(p.current), rate)
	}
	p.drawn = true
}

func (p *progressBar) Finish() {
	if !p.tty {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drawn {
		p.renderLocked(time.Now())
		fmt.Fprintln(os.Stderr)
		p.drawn = false
	}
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
