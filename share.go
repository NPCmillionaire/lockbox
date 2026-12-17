package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
)

const (
	litterboxAPI       = "https://litterbox.catbox.moe/resources/internals/api.php"
	litterboxMaxBytes  = 1 << 30 // 1 GiB
	defaultMaxFetchLen = 2 << 30 // 2 GiB
)

func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			ExpectContinueTimeout: 5 * time.Second,
		},
	}
}

// buildShareLink returns the link to hand out. A one-time X25519 key goes
// in the #fragment, which browsers and HTTP clients never send to the server.
func buildShareLink(base string, id *age.X25519Identity) string {
	if id == nil {
		return base
	}
	return base + "#" + id.String()
}

// uploadLitterbox uploads the (already encrypted) file to litterbox.catbox.moe,
// a free temporary host that deletes files after `expire` (1h, 12h, 24h, 72h).
func uploadLitterbox(path, expire string, pb *progressBar) (string, error) {
	switch expire {
	case "1h", "12h", "24h", "72h":
	default:
		return "", errors.New("--expire must be 1h, 12h, 24h or 72h")
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Size() > litterboxMaxBytes {
		return "", fmt.Errorf("encrypted archive (%s) exceeds litterbox 1 GiB limit; use --via local, tailscale, tor, or url", humanBytes(st.Size()))
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		var err error
		if err = mw.WriteField("reqtype", "fileupload"); err == nil {
			err = mw.WriteField("time", expire)
		}
		var part io.Writer
		if err == nil {
			part, err = mw.CreateFormFile("fileToUpload", "data.lbx")
		}
		if err == nil {
			var src io.Reader = f
			if pb != nil {
				src = &progressReader{r: f, pb: pb}
			}
			_, err = io.Copy(part, src)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	req, err := http.NewRequest("POST", litterboxAPI, pr)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("User-Agent", "lockbox/"+version)
	resp, err := newHTTPClient().Do(req)
	if pb != nil {
		pb.Finish()
	}
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	link := strings.TrimSpace(string(body))
	if resp.StatusCode != 200 || !strings.HasPrefix(link, "https://") {
		return "", fmt.Errorf("upload failed (%s): %s", resp.Status, link)
	}
	return link, nil
}

// uploadPutURL uploads the encrypted file via HTTP PUT to a user-provided URL
// (such as an S3 / Cloudflare R2 / Backblaze B2 presigned PUT URL, WebDAV, or
// self-hosted drop server).
func uploadPutURL(path, putURL, getURL string, pb *progressBar) (string, error) {
	if putURL == "" {
		return "", errors.New("--via url requires --put-url <url>")
	}
	u, err := url.Parse(putURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid --put-url %q", putURL)
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	var body io.Reader = f
	if pb != nil {
		body = &progressReader{r: f, pb: pb}
	}
	req, err := http.NewRequest(http.MethodPut, putURL, body)
	if err != nil {
		return "", err
	}
	req.ContentLength = st.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "lockbox/"+version)

	resp, err := newHTTPClient().Do(req)
	if pb != nil {
		pb.Finish()
	}
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("PUT upload failed (%s): %s", resp.Status, strings.TrimSpace(string(respBody)))
	}
	if getURL != "" {
		return getURL, nil
	}
	trimmed := strings.TrimSpace(string(respBody))
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed, nil
	}
	// Default: strip presigned query params from PUT URL.
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

type localShareInfo struct {
	RawURLs []string // /<tok>.lbx for `lockbox fetch`
	WebURLs []string // /<tok> for browser decryption (if enabled)
	Port    int
}

// serveLocal serves path over HTTP at a random unguessable URL until it has
// been downloaded `downloads` times (0 = until Ctrl-C). If webUI is true, it
// also serves a zero-knowledge browser decryptor at /<token>.
func serveLocal(path, addr string, downloads int, webUI bool, label string, hostOverride []string, onReady func(info localShareInfo)) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serveLocalCtx(ctx, path, addr, downloads, webUI, label, hostOverride, onReady)
}

// serveLocalCtx is serveLocal that stops when ctx is cancelled.
func serveLocalCtx(ctx context.Context, path, addr string, downloads int, webUI bool, label string, hostOverride []string, onReady func(info localShareInfo)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	tokHex := hex.EncodeToString(tok)
	blobRoute := "/" + tokHex + ext
	webRoute := "/" + tokHex

	var (
		mu       sync.Mutex
		claimed  int
		inFlight int
		done     = make(chan struct{})
		doneOnce sync.Once
	)
	finish := func() { doneOnce.Do(func() { close(done) }) }

	serveBlob := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Reserve a download slot BEFORE streaming to prevent concurrent races.
		mu.Lock()
		if downloads > 0 && claimed >= downloads {
			mu.Unlock()
			http.Error(w, "gone", http.StatusGone)
			return
		}
		claimed++
		slot := claimed
		inFlight++
		mu.Unlock()

		defer func() {
			mu.Lock()
			inFlight--
			shouldStop := downloads > 0 && claimed >= downloads && inFlight == 0
			mu.Unlock()
			if shouldStop {
				finish()
			}
		}()

		f, err := os.Open(path)
		if err != nil {
			http.Error(w, "gone", http.StatusGone)
			return
		}
		defer f.Close()
		if st, err := f.Stat(); err == nil {
			w.Header().Set("Content-Length", fmt.Sprint(st.Size()))
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		if _, err := io.Copy(w, f); err != nil {
			return
		}
		fmt.Fprintf(notices, "downloaded by %s (%d)\n", r.RemoteAddr, slot)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(blobRoute, serveBlob)
	if webUI {
		page := renderWebReceiver(blobRoute, "", label)
		mux.HandleFunc(webRoute, func(w http.ResponseWriter, r *http.Request) {
			// lockbox fetch asks for the browser link too: hand it the file.
			if strings.HasPrefix(r.UserAgent(), "lockbox/") {
				serveBlob(w, r)
				return
			}
			mu.Lock()
			exhausted := downloads > 0 && claimed >= downloads && inFlight == 0
			mu.Unlock()
			if exhausted {
				http.Error(w, "gone", http.StatusGone)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, page)
		})
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}

	port := ln.Addr().(*net.TCPAddr).Port
	hosts := hostOverride
	if len(hosts) == 0 {
		hosts = lanIPs()
	}
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	info := localShareInfo{Port: port}
	for _, h := range hosts {
		hp := net.JoinHostPort(h, fmt.Sprint(port))
		info.RawURLs = append(info.RawURLs, "http://"+hp+blobRoute)
		if webUI {
			info.WebURLs = append(info.WebURLs, "http://"+hp+webRoute)
		}
	}
	onReady(info)

	go func() {
		select {
		case <-done:
		case <-ctx.Done():
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func lanIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// tailscaleHosts discovers the local Tailscale MagicDNS hostname (if available)
// and Tailscale CGNAT IPv4 address (100.64.0.0/10).
func tailscaleHosts() ([]string, string, error) {
	var hosts []string
	var bindIP string

	// Try `tailscale status --json` first for MagicDNS name + IP.
	if out, err := exec.Command("tailscale", "status", "--json").Output(); err == nil {
		var st struct {
			Self struct {
				DNSName      string   `json:"DNSName"`
				TailscaleIPs []string `json:"TailscaleIPs"`
			} `json:"Self"`
		}
		if json.Unmarshal(out, &st) == nil {
			if name := strings.TrimSuffix(st.Self.DNSName, "."); name != "" {
				hosts = append(hosts, name)
			}
			for _, ip := range st.Self.TailscaleIPs {
				if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
					bindIP = ip
					hosts = append(hosts, ip)
					break
				}
			}
		}
	}

	// Fallback: inspect local network interfaces for 100.64.0.0/10 (Tailscale CGNAT).
	if bindIP == "" {
		_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && cgnat.Contains(n.IP) {
				bindIP = n.IP.String()
				hosts = append(hosts, bindIP)
				break
			}
		}
	}
	if len(hosts) == 0 {
		return nil, "", errors.New("no Tailscale interface found (is Tailscale running?)")
	}
	return hosts, bindIP, nil
}

// serveTor creates an ephemeral v3 .onion service via a local Tor ControlPort
// (default 127.0.0.1:9051) and serves the encrypted file through it. Closing
// the control connection automatically destroys the ephemeral onion service.
func serveTor(path, controlAddr, controlPass string, downloads int, webUI bool, label string, onReady func(info localShareInfo)) error {
	if controlAddr == "" {
		controlAddr = os.Getenv("TOR_CONTROL_ADDR")
	}
	if controlAddr == "" {
		controlAddr = "127.0.0.1:9051"
	}
	conn, err := net.DialTimeout("tcp", controlAddr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("cannot connect to Tor ControlPort at %s: %w (ensure Tor is running with ControlPort 9051)", controlAddr, err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	sendCtrl := func(cmd string) ([]string, error) {
		if _, err := fmt.Fprintf(conn, "%s\r\n", cmd); err != nil {
			return nil, err
		}
		var lines []string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, err
			}
			line = strings.TrimRight(line, "\r\n")
			lines = append(lines, line)
			if len(line) < 4 {
				break
			}
			if line[3] == ' ' {
				if !strings.HasPrefix(line, "250") {
					return lines, fmt.Errorf("tor control error: %s", line)
				}
				break
			}
		}
		return lines, nil
	}

	// Authenticate using password, cookie file, or null auth.
	if controlPass != "" {
		if _, err := sendCtrl(fmt.Sprintf("AUTHENTICATE %q", controlPass)); err != nil {
			return err
		}
	} else {
		infoLines, err := sendCtrl("PROTOCOLINFO 1")
		if err != nil {
			return err
		}
		var cookiePath string
		for _, l := range infoLines {
			if idx := strings.Index(l, `COOKIEFILE="`); idx >= 0 {
				rest := l[idx+len(`COOKIEFILE="`):]
				if end := strings.IndexByte(rest, '"'); end >= 0 {
					cookiePath = rest[:end]
				}
			}
		}
		if cookiePath != "" {
			cookie, err := os.ReadFile(cookiePath)
			if err != nil {
				return fmt.Errorf("reading Tor auth cookie %s: %w", cookiePath, err)
			}
			if _, err := sendCtrl("AUTHENTICATE " + hex.EncodeToString(cookie)); err != nil {
				return err
			}
		} else {
			if _, err := sendCtrl("AUTHENTICATE"); err != nil {
				return fmt.Errorf("Tor authentication failed (set TOR_CONTROL_PASSWORD or enable CookieAuthentication): %w", err)
			}
		}
	}

	// Start local loopback server on an ephemeral port, then expose via ADD_ONION.
	return serveLocal(path, "127.0.0.1:0", downloads, webUI, label, []string{"127.0.0.1"}, func(local localShareInfo) {
		lines, err := sendCtrl(fmt.Sprintf("ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:%d", local.Port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating Tor onion service: %v\n", err)
			return
		}
		var serviceID string
		for _, l := range lines {
			if after, ok := strings.CutPrefix(l, "250-ServiceID="); ok {
				serviceID = strings.TrimSpace(after)
			}
		}
		if serviceID == "" {
			fmt.Fprintln(os.Stderr, "error: Tor did not return a ServiceID")
			return
		}
		onionHost := serviceID + ".onion"
		onionInfo := localShareInfo{Port: 80}
		for _, raw := range local.RawURLs {
			if u, err := url.Parse(raw); err == nil {
				onionInfo.RawURLs = append(onionInfo.RawURLs, "http://"+onionHost+u.Path)
			}
		}
		for _, web := range local.WebURLs {
			if u, err := url.Parse(web); err == nil {
				onionInfo.WebURLs = append(onionInfo.WebURLs, "http://"+onionHost+u.Path)
			}
		}
		onReady(onionInfo)
	})
}

// fetchLink downloads a share link (fragment stripped) into anonymous temp
// storage, validates the age header prefix on the first bytes before saving
// large bodies, enforces maxBytes, and returns the body plus the key fragment.
func fetchLink(link string, maxBytes int64, pb *progressBar) (*os.File, string, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxFetchLen
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	key := u.Fragment
	u.Fragment = ""

	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "lockbox/"+version)

	resp, err := newHTTPClient().Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("download failed: %s (link may have expired)", resp.Status)
	}
	if resp.ContentLength > maxBytes {
		return nil, "", fmt.Errorf("remote file (%s) exceeds max download size (%s)", humanBytes(resp.ContentLength), humanBytes(maxBytes))
	}
	if resp.ContentLength > 0 {
		pb.SetTotal(resp.ContentLength)
	}

	// Validate magic header BEFORE buffering the full payload to disk.
	head := make([]byte, 21)
	nHead, err := io.ReadFull(resp.Body, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, "", fmt.Errorf("reading response header: %w", err)
	}
	head = head[:nHead]
	if !bytes.HasPrefix(head, []byte("age-encryption.org/")) {
		return nil, "", errors.New("link does not point to a lockbox file")
	}

	tmp, err := os.CreateTemp("", "lockbox-dl-*")
	if err != nil {
		return nil, "", err
	}
	// Best-effort anonymous unlink (on Unix vanishes when closed; on Windows we clean up via caller if needed).
	tmpName := tmp.Name()
	_ = os.Remove(tmpName)

	if _, err := tmp.Write(head); err != nil {
		tmp.Close()
		return nil, "", err
	}
	if pb != nil {
		pb.Add(int64(len(head)))
	}

	lr := &io.LimitedReader{R: resp.Body, N: maxBytes - int64(len(head)) + 1}
	var src io.Reader = lr
	if pb != nil {
		src = &progressReader{r: lr, pb: pb}
	}
	written, err := io.Copy(tmp, src)
	if pb != nil {
		pb.Finish()
	}
	if err != nil {
		tmp.Close()
		return nil, "", err
	}
	if int64(len(head))+written > maxBytes {
		tmp.Close()
		return nil, "", fmt.Errorf("download exceeds max size (%s); pass --max-size to raise limit", humanBytes(maxBytes))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		tmp.Close()
		return nil, "", err
	}
	return tmp, key, nil
}

// extractHostPort helper for local URL formatting.
func defaultHTMLOutPath(src string) string {
	base := filepath.Base(filepath.Clean(src))
	base = strings.TrimSuffix(base, ext)
	if base == "" || base == "." {
		base = "lockbox-drop"
	}
	return base + ".html"
}
