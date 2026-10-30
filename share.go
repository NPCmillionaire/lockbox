package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
)

const litterboxAPI = "https://litterbox.catbox.moe/resources/internals/api.php"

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
func uploadLitterbox(path, expire string) (string, error) {
	switch expire {
	case "1h", "12h", "24h", "72h":
	default:
		return "", errors.New("--expire must be 1h, 12h, 24h or 72h")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		mw.WriteField("reqtype", "fileupload")
		mw.WriteField("time", expire)
		part, err := mw.CreateFormFile("fileToUpload", "data.lbx")
		if err == nil {
			_, err = io.Copy(part, f)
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
	req.Header.Set("User-Agent", "lockbox")
	resp, err := http.DefaultClient.Do(req)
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

// serveLocal serves path over HTTP at a random unguessable URL until it has
// been downloaded `downloads` times (0 = until Ctrl-C).
func serveLocal(path, addr string, downloads int, onReady func(urls []string)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	route := "/" + hex.EncodeToString(tok) + ext

	var mu sync.Mutex
	done := make(chan struct{})
	served := 0
	mux := http.NewServeMux()
	mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
		f, err := os.Open(path)
		if err != nil {
			http.Error(w, "gone", http.StatusGone)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := io.Copy(w, f); err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		served++
		fmt.Fprintf(os.Stderr, "downloaded by %s (%d)\n", r.RemoteAddr, served)
		if downloads > 0 && served == downloads {
			close(done)
		}
	})
	srv := &http.Server{Handler: mux}

	port := ln.Addr().(*net.TCPAddr).Port
	var urls []string
	for _, ip := range lanIPs() {
		urls = append(urls, fmt.Sprintf("http://%s%s", net.JoinHostPort(ip, fmt.Sprint(port)), route))
	}
	if len(urls) == 0 {
		urls = append(urls, fmt.Sprintf("http://127.0.0.1:%d%s", port, route))
	}
	onReady(urls)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-done:
		case <-sig:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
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

// fetchLink downloads a share link (fragment stripped) into memory-limited
// temp storage and returns the body plus the key from the fragment, if any.
func fetchLink(link string) (*os.File, string, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, "", err
	}
	key := u.Fragment
	u.Fragment = ""
	resp, err := http.Get(u.String())
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, "", fmt.Errorf("download failed: %s (link may have expired)", resp.Status)
	}
	tmp, err := os.CreateTemp("", "lockbox-dl-*")
	if err != nil {
		return nil, "", err
	}
	os.Remove(tmp.Name()) // anonymous: vanishes when closed
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return nil, "", err
	}
	tmp.Seek(0, io.SeekStart)
	// Quick sanity check before handing to the decryptor.
	head := make([]byte, 21)
	io.ReadFull(tmp, head)
	tmp.Seek(0, io.SeekStart)
	if !bytes.HasPrefix(head, []byte("age-encryption.org/")) {
		tmp.Close()
		return nil, "", errors.New("link does not point to a lockbox file")
	}
	return tmp, key, nil
}
