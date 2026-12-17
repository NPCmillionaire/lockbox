package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

type headerRecipient struct {
	Type   string
	Detail string
}

type vaultHeader struct {
	Version    string
	Recipients []headerRecipient
}

// inspectHeader parses the plaintext age header without decrypting.
func inspectHeader(path string) (*vaultHeader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseHeader(f)
}

// hasScrypt reports whether the vault is passphrase-locked.
func (vh *vaultHeader) hasScrypt() bool {
	for _, r := range vh.Recipients {
		if r.Type == "scrypt" {
			return true
		}
	}
	return false
}

// kind summarises the recipients, e.g. "passphrase" or "2× ssh-ed25519".
func (vh *vaultHeader) kind() string {
	if len(vh.Recipients) == 0 {
		return "unknown"
	}
	counts := map[string]int{}
	var order []string
	for _, r := range vh.Recipients {
		label := r.Type
		switch r.Type {
		case "scrypt":
			label = "passphrase"
		case "X25519":
			label = "X25519 key"
		case "mlkem768x25519":
			label = "post-quantum key"
		}
		if counts[label] == 0 {
			order = append(order, label)
		}
		counts[label]++
	}
	var parts []string
	for _, label := range order {
		if counts[label] > 1 {
			parts = append(parts, fmt.Sprintf("%d× %s", counts[label], label))
		} else {
			parts = append(parts, label)
		}
	}
	return strings.Join(parts, ", ")
}

func parseHeader(r io.Reader) (*vaultHeader, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 128<<10))
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "age-encryption.org/") {
		return nil, errors.New("not a lockbox file")
	}
	vh := &vaultHeader{Version: strings.TrimSpace(sc.Text())}
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "---") {
			break
		}
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		fields := strings.Fields(line[3:])
		if len(fields) == 0 {
			continue
		}
		rec := headerRecipient{Type: fields[0]}
		switch fields[0] {
		case "scrypt":
			if len(fields) >= 3 {
				rec.Detail = "work factor 2^" + fields[2]
			}
		case "ssh-ed25519", "ssh-rsa":
			if len(fields) >= 2 {
				rec.Detail = "fingerprint " + fields[1]
			}
		case "mlkem768x25519":
			rec.Detail = "post-quantum hybrid"
		case "X25519":
			rec.Detail = "public key / share key"
		}
		vh.Recipients = append(vh.Recipients, rec)
	}
	return vh, nil
}

// headerKind reports a concise summary of how an .lbx file is locked.
func headerKind(path string) (string, error) {
	vh, err := inspectHeader(path)
	if err != nil {
		return "", err
	}
	return vh.kind(), nil
}

// parseRecipientArg parses a single -r argument:
//   - age1... (X25519)
//   - age1pq1... (ML-KEM-768+X25519 post-quantum hybrid)
//   - ssh-ed25519 ... / ssh-rsa ...
//   - github:<username> (fetches https://github.com/<username>.keys)
//   - path to a .pub or recipients file
func parseRecipientArg(arg string) ([]age.Recipient, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, errors.New("empty recipient")
	}
	if strings.HasPrefix(arg, "github:") {
		user := strings.TrimSpace(strings.TrimPrefix(arg, "github:"))
		if user == "" || strings.ContainsAny(user, "/\\?#@ ") {
			return nil, fmt.Errorf("invalid github username %q", user)
		}
		return fetchGitHubRecipients(user)
	}
	if r, ok, err := tryParseSingleRecipient(arg); ok || err != nil {
		if err != nil {
			return nil, err
		}
		return []age.Recipient{r}, nil
	}
	// If it's an existing file (e.g. ~/.ssh/id_ed25519.pub), load it cleanly.
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		return parseRecipientsFile(arg)
	}
	return nil, fmt.Errorf("unsupported recipient %q (expected age1..., age1pq1..., ssh-ed25519/ssh-rsa, github:<user>, or key file)", arg)
}

func tryParseSingleRecipient(line string) (age.Recipient, bool, error) {
	line = strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(line, "age1pq1"):
		r, err := age.ParseHybridRecipient(line)
		return r, true, err
	case strings.HasPrefix(line, "age1"):
		r, err := age.ParseX25519Recipient(line)
		return r, true, err
	case strings.HasPrefix(line, "ssh-ed25519 "), strings.HasPrefix(line, "ssh-rsa "):
		r, err := agessh.ParseRecipient(line)
		return r, true, err
	default:
		return nil, false, nil
	}
}

func parseRecipientsFile(path string) ([]age.Recipient, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseRecipientsReader(f, path)
}

func parseRecipientsReader(r io.Reader, source string) ([]age.Recipient, error) {
	var out []age.Recipient
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rec, ok, err := tryParseSingleRecipient(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, lineNo, err)
		}
		if !ok {
			// Skip unsupported SSH key types (e.g. ecdsa-sha2-nistp256) when loading
			// authorized_keys / github.keys files, fail otherwise.
			if strings.HasPrefix(line, "ecdsa-") || strings.HasPrefix(line, "sk-") {
				continue
			}
			return nil, fmt.Errorf("%s:%d: unrecognized recipient key", source, lineNo)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no supported recipients found in %s", source)
	}
	return out, nil
}

func fetchGitHubRecipients(user string) ([]age.Recipient, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	url := fmt.Sprintf("https://github.com/%s.keys", user)
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github.com/%s.keys returned %s", user, resp.Status)
	}
	return parseRecipientsReader(resp.Body, "github:"+user)
}

// loadIdentities loads age (X25519 / PQ) or SSH private key files.
// Also checks LOCKBOX_IDENTITY if paths is empty.
func loadIdentities(paths []string) ([]age.Identity, error) {
	if len(paths) == 0 {
		if env := strings.TrimSpace(os.Getenv("LOCKBOX_IDENTITY")); env != "" {
			if strings.HasPrefix(env, "AGE-SECRET-KEY-") {
				return age.ParseIdentities(strings.NewReader(env + "\n"))
			}
			paths = []string{env}
		}
	}
	var ids []age.Identity
	for _, p := range paths {
		loaded, err := loadIdentityFile(p)
		if err != nil {
			return nil, err
		}
		ids = append(ids, loaded...)
	}
	return ids, nil
}

func loadIdentityFile(path string) ([]age.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		id, err := agessh.ParseIdentity(data)
		if err == nil {
			return []age.Identity{id}, nil
		}
		var pmErr *ssh.PassphraseMissingError
		if errors.As(err, &pmErr) {
			pub := pmErr.PublicKey
			if pub == nil {
				if pubBytes, perr := os.ReadFile(path + ".pub"); perr == nil {
					pub, _, _, _, _ = ssh.ParseAuthorizedKey(pubBytes)
				}
			}
			prompt := func() ([]byte, error) {
				return readSSHKeyPassphrase(path)
			}
			if pub != nil {
				encID, eerr := agessh.NewEncryptedSSHIdentity(pub, data, prompt)
				if eerr != nil {
					return nil, eerr
				}
				return []age.Identity{encID}, nil
			}
			// Fallback: decrypt immediately when no .pub is available.
			pass, perr := prompt()
			if perr != nil {
				return nil, perr
			}
			raw, perr := ssh.ParseRawPrivateKeyWithPassphrase(data, pass)
			if perr != nil {
				return nil, fmt.Errorf("unlocking SSH key %s: %w", path, perr)
			}
			// Re-marshal is unnecessary; agessh only supports ed25519 and rsa.
			return nil, fmt.Errorf("unlocked SSH key %s (type %T); place matching %s.pub next to it", path, raw, path)
		}
		return nil, fmt.Errorf("parsing SSH identity %s: %w", path, err)
	}
	parsed, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parsing identity %s: %w", path, err)
	}
	return parsed, nil
}

// sshPassPrompt, when set (by the TUI), asks for an SSH key passphrase.
var sshPassPrompt func(keyPath string) ([]byte, error)

func readSSHKeyPassphrase(keyPath string) ([]byte, error) {
	if p := os.Getenv("LOCKBOX_SSH_PASSPHRASE"); p != "" {
		return []byte(p), nil
	}
	if sshPassPrompt != nil {
		return sshPassPrompt(keyPath)
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("SSH key %s is encrypted; set LOCKBOX_SSH_PASSPHRASE or run interactively", keyPath)
	}
	fmt.Fprintf(os.Stderr, "%sPassphrase for %s: ", pe.paint(sAccent, "› "), keyPath)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return p, err
}

// generateKeyFile creates a new age X25519 (or ML-KEM-768+X25519 with pq=true)
// identity file at outPath (or prints to stdout if outPath == "").
func generateKeyFile(outPath string, pq bool, force bool) (pub string, secretText string, err error) {
	var sec string
	if pq {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return "", "", err
		}
		pub = id.Recipient().String()
		sec = id.String()
	} else {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return "", "", err
		}
		pub = id.Recipient().String()
		sec = id.String()
	}
	content := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n",
		time.Now().UTC().Format(time.RFC3339), pub, sec)
	if outPath == "" {
		return pub, content, nil
	}
	if !force {
		if _, err := os.Lstat(outPath); err == nil {
			return "", "", withHint(fmt.Errorf("%s already exists", outPath), "pass -f to overwrite it, or choose another path with -o")
		}
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(outPath, []byte(content), 0o600); err != nil {
		return "", "", err
	}
	return pub, content, nil
}
