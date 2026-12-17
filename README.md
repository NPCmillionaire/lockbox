# lockbox

**Encrypt folders into a single `.lbx` vault, inspect or re-key without touching disk, shred originals, and share zero-knowledge links (CLI, QR code, or in-browser decryptor).**

[![CI](https://github.com/legitbizXYZ/lockbox/actions/workflows/ci.yml/badge.svg)](https://github.com/legitbizXYZ/lockbox/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Format: age v1](https://img.shields.io/badge/format-age%20v1%20compatible-black)

`lockbox` is a single static binary with minimal dependencies (`filippo.io/age` + `golang.org/x/term`). Every `.lbx` file is a standard [`age`](https://age-encryption.org) v1 encrypted `tar.gz` archive — meaning you are never locked into proprietary tooling:

```sh
age -d secrets.lbx | tar xz
```

---

## Features

- **Verified encryption before destruction:** `lockbox lock --shred` writes atomically to a temp file, decrypts it back, and verifies its SHA-256 hash matches the plaintext stream before touching the original.
- **Standard `age` v1 + Post-Quantum + SSH keys:** Lock vaults with a passphrase (scrypt), Diceware generator (`--gen`), `age1...` public keys, **post-quantum ML-KEM-768+X25519** (`age1pq1...`), SSH keys (`ssh-ed25519` / `ssh-rsa`), or straight from `github:<username>`.
- **Zero-disk-plaintext vault inspection & rotation:**
  - `lockbox ls` lists vault contents in memory without extracting.
  - `lockbox cat` streams a single file to stdout (pipe secrets directly without writing plaintext to disk).
  - `lockbox rekey` rotates passphrases or swaps recipients **in memory**, atomically replacing the vault.
  - `lockbox unlock --file <path>` extracts just the file(s) you need.
  - `lockbox add` / `lockbox rm` change what's inside a vault without unlocking it to disk.
  - `lockbox open` unlocks into a private temp folder (RAM on Linux), lets you edit, then re-locks only if something changed and shreds the copy.
  - `lockbox cat --clip` copies a secret to the clipboard and clears it after 30 seconds.
  - `lockbox verify` fully decrypts and checks vaults (every authentication tag and checksum) without writing anything.
- **Zero-knowledge sharing (6 transports):**
  - `litterbox` — temporary encrypted host (1h / 12h / 24h / 72h, up to 1 GiB) with `#key` fragment.
  - `local` — LAN HTTP server with race-free `--downloads N` limit, **terminal QR code**, and **zero-CDN in-browser decryptor** (works on phones over plain HTTP!).
  - `html` — single **self-contained offline `.html` drop file** (email or carry on USB; decrypts in any browser with zero internet).
  - `url` — HTTP `PUT` to any S3, Cloudflare R2, Backblaze B2 presigned URL, or WebDAV endpoint.
  - `tailscale` — auto-discovers your Tailscale MagicDNS / `100.64.0.0/10` address for private tailnet transfers.
  - `tor` — spins up an ephemeral Tor v3 `.onion` service via Tor's ControlPort and tears it down on exit.
- **Hardened extraction & shredding:** Rejects path traversal, escaping/absolute symlinks, and decompression bombs; shreds read-only files/directories with ChaCha8 overwrite + `fsync` + random rename scrubbing while blocking `/`, `$HOME`, drive roots, and mount points.
- **USB drives:** `lockbox drive seal` turns everything on a stick into one verified vault, and `lockbox drive kit` adds lockbox for macOS, Linux and Windows (checksum-verified downloads) with launchers and an offline guide. Use either or both.

---

## Install

### Homebrew (macOS, Linux)
```sh
brew install legitbizXYZ/tap/lockbox
```

### Arch Linux (AUR)
```sh
yay -S lockbox-bin
```

### Debian / Fedora
Download the `.deb` or `.rpm` from [GitHub Releases](https://github.com/legitbizXYZ/lockbox/releases) and install it with `sudo apt install ./lockbox_*.deb` or `sudo dnf install ./lockbox-*.rpm`.

### From Go
```sh
go install github.com/legitbizXYZ/lockbox@latest
```

### From Source
```sh
git clone https://github.com/legitbizXYZ/lockbox.git
cd lockbox
make build
sudo mv lockbox /usr/local/bin/
```

### Prebuilt Binaries
Download the static binary for macOS (`arm64`/`amd64`), Linux (`amd64`/`arm64`/`arm`), or Windows (`amd64`/`arm64`) from [GitHub Releases](https://github.com/legitbizXYZ/lockbox/releases). Every release ships `checksums.txt` and a build provenance attestation: `gh attestation verify lockbox_*.tar.gz --repo legitbizXYZ/lockbox`.

---

## Quick Start

```sh
# 1. Lock a folder with a generated 6-word Diceware passphrase & shred the original after verification
lockbox lock secrets/ --gen --shred

# 2. Inspect header metadata (no passphrase needed)
lockbox info secrets.lbx

# 3. Peek inside without writing plaintext to disk
lockbox ls secrets.lbx
lockbox cat secrets.lbx keys/api.env

# 4. Extract a single file or the entire vault
lockbox unlock secrets.lbx --file keys/api.env -o ./restored
lockbox unlock secrets.lbx

# 5. Rotate the passphrase in place (never writes plaintext to disk)
lockbox rekey secrets.lbx --gen

# 6. Share a folder over LAN with QR code + phone browser decryptor (stops after 1 download)
lockbox share secrets/ --via local

# 7. Share via temporary cloud link (key stays after '#', never sent to server)
lockbox share secrets/ --expire 12h
lockbox fetch 'https://litter.catbox.moe/abcdef.lbx#AGE-SECRET-KEY-1...'
```

---

## Interactive App

Run `lockbox` with no arguments (or `lockbox ui`) for a full-screen app that walks you through every task. You don't need to remember any flags.

```
  ▌ l  Lock      Encrypt a file or folder into a vault
    u  Unlock    Decrypt a vault and extract its files
    p  Peek      Look inside a vault without writing to disk
    s  Share     Send via QR code, temporary link or HTML file
    f  Fetch     Download and open a share link
    r  Rekey     Change the passphrase on a vault
    e  Edit      Open a vault in a private temp folder, then re-lock changes
    d  Drive     Seal a USB drive and/or add the unlock kit
    k  New key   Create a key pair for public-key locking
    x  Shred     Overwrite and delete a file or folder for good
```

- **Built-in file picker:** use the arrow keys to move, type to filter, press `/` or `→` to open a folder, `Tab` to choose a folder and `~` to jump home. Vaults show how they're locked.
- **Passphrases:** generate a six-word passphrase, or type your own and watch the strength meter. Lockbox checks the passphrase against the vault before doing any work.
- **Peek:** browse a vault and read files decrypted in memory only. Nothing is written to disk. Press `a` to add files, `x` twice to remove one, and `c` while viewing a file to copy it (the clipboard clears after 30 seconds).
- **Edit:** unlocks into a private temp folder; edit with any app, then press `Enter` to re-lock (or `d` twice to discard). The copy is shredded either way.
- **Drive:** pick a drive, tick **Seal contents** and/or **Install the unlock kit**, and go.
- **Share:** shows a scannable QR code and the link. Press `c` to copy the link (OSC 52). Press `Esc` to stop sharing.
- **Shred:** shows what will be destroyed, and you type the name to confirm.

The app respects `NO_COLOR` and needs no extra dependencies: it's drawn with `golang.org/x/term`.

---

## Settings

Lockbox reads an optional config file: `~/.config/lockbox/config` (or `$XDG_CONFIG_HOME/lockbox/config`, `%AppData%\lockbox\config` on Windows, or the path in `LOCKBOX_CONFIG`). Command-line flags beat environment variables, which beat the file, which beats the built-in defaults.

```ini
[look]
theme   = noir      # noir (emerald) | mono (bold/dim only)
accent  = #10b981   # optional accent colour override
color   = auto      # auto | always | never   (NO_COLOR still wins)
symbols = unicode   # unicode (◆ ◇ ∅) | ascii ([L] [!] [-])
mark-originals = true

[lock]
generate = false    # lock with a generated passphrase by default (--gen=false to type one)
words    = 6
shred    = off      # off | ask | always (after a verified lock)
passes   = 3

[share]
via       = litterbox
expire    = 24h
downloads = 1

[keys]
identity = ~/.config/lockbox/key.txt   # a path, never the key itself
```

```sh
lockbox config                     # every setting, its value and where it came from
lockbox config set lock.words 8
lockbox config unset lock.words
lockbox config edit                # opens $EDITOR on a commented template
```

Every setting can also be set from the environment, for example `LOCKBOX_LOCK_WORDS=8` or `LOCKBOX_LOOK_SYMBOLS=ascii`. The app has a **Settings** screen (`o`) that edits the same file. Lockbox refuses to store passphrases or key material in the config.

### Seeing what's locked

Lockbox marks state with three symbols: `◆` vault, `◇` plaintext original still next to its vault, `∅` shredded.

```sh
$ lockbox status
◆ proj.lbx  passphrase  316 B
  ◇ proj/  original still on disk → lockbox shred proj
1 vault · 1 original still on disk
```

`lockbox lock` ends with the same summary, and the app's file picker flags originals in amber. Add `-r` to `status` to scan subfolders.

---

## Command Reference

### `lockbox lock`
Encrypt a folder or single file into a `.lbx` vault.

```sh
lockbox lock <path> [flags]
```

| Flag | Description |
|---|---|
| `-o <file>` | Output path (default `<path>.lbx`) |
| `--gen` | Generate a 6-word Diceware passphrase (66 bits of entropy from 2,048 curated words) |
| `--gen-words <N>` | Word count for `--gen` (default `6`, 11 bits/word) |
| `--gen-code` | Generate a 160-bit base32 code passphrase (`xxxx-xxxx-...`) instead of words |
| `-r <recipient>` | Encrypt to public key: `age1...`, `age1pq1...`, `ssh-ed25519 ...`, `ssh-rsa ...`, `github:<user>`, or `.pub` file (repeatable) |
| `-R <file>` | Load recipients from a file (repeatable) |
| `-i <key>` | Identity file to decrypt-verify a public-key lock before `--shred` |
| `--exclude <glob>` | Exclude matching files/dirs, e.g. `--exclude '*.tmp' --exclude .git` (repeatable) |
| `--gitignore` | Respect `.gitignore` rules inside the source tree |
| `--shred` | Permanently shred the original after a verified lock |
| `--passes <N>` | Overwrite passes for `--shred` (default `3`) |
| `-y` | Skip shred confirmation prompt |

### `lockbox unlock`
Decrypt and extract a `.lbx` vault (automatically creates `-o` if it doesn't exist; refuses to overwrite existing files).

```sh
lockbox unlock <file.lbx> [-o dir] [-i key ...] [--file path ...] [--max-size MB] [--shred]
```

- Pass `--file path/inside/vault` (repeatable) to extract only specific files or subdirectories.
- Pass `-i ~/.config/lockbox/key.txt` or `-i ~/.ssh/id_ed25519` (passphrase-protected SSH keys are supported).
- `--max-size` sets the uncompressed extraction safety cap in MiB (default `10240`, i.e. 10 GiB).

### `lockbox ls` & `lockbox cat`
Inspect vault contents **entirely in memory** — ideal on untrusted machines or when pulling a single secret into a pipeline.

```sh
lockbox ls  secrets.lbx [-i key]
lockbox cat secrets.lbx path/to/secret.txt [-i key]
lockbox cat secrets.lbx .env | grep API_KEY
lockbox cat secrets.lbx github-token --clip          # clipboard, cleared after 30s (--clear N)
```

### `lockbox add` & `lockbox rm`
Change what's inside a vault without unlocking it to disk. The vault is decrypted, changed and re-encrypted as a stream, verified, then swapped in atomically. Passphrase vaults keep their passphrase; key vaults are re-locked to the same key. A vault shared with several keys needs every recipient passed with `-r`.

```sh
lockbox add secrets.lbx new.env                 # replaces an existing new.env
lockbox add secrets.lbx scans/ --to docs        # into docs/ inside the vault
lockbox rm  secrets.lbx docs/drafts old.env
```

### `lockbox open`
An edit session: unlock into a private `0700` temp folder (`/dev/shm` on Linux, so plaintext stays in RAM), edit with any app, press `Enter`, and lockbox re-locks only if something changed, then shreds the temp copy. Type `discard` to throw changes away; `Ctrl-C` saves rather than leaving plaintext behind. If the vault changed while you were editing, your version is saved next to it as `<name>-edited.lbx`.

```sh
lockbox open notes.lbx
lockbox open notes.lbx --shell     # a shell in the folder; exit to re-lock
lockbox open notes.lbx --reveal    # also show it in Finder / Explorer
```

### `lockbox verify`
Decrypt and read every byte of one or more vaults, checking every authentication tag and the archive checksum, without writing anything. Exits 1 if any vault fails.

```sh
lockbox verify /Volumes/USB/*.lbx
```

### `lockbox rekey`
Re-encrypt a vault to a new passphrase or new set of public-key recipients without writing plaintext to disk.

```sh
# Rotate passphrase in place with a new Diceware passphrase
lockbox rekey secrets.lbx --gen

# Migrate a passphrase vault to a post-quantum keypair
lockbox rekey secrets.lbx -r age1pq1...

# Rotate team access (replace recipients file)
lockbox rekey team.lbx -i my.key -R new-team-recipients.txt
```

### `lockbox keygen`
Generate a native `age` X25519 or **post-quantum ML-KEM-768+X25519** keypair (`0600` file permissions).

```sh
lockbox keygen -o ~/.config/lockbox/key.txt          # standard X25519 (age1...)
lockbox keygen -o ~/.config/lockbox/pq.key --pq      # post-quantum hybrid (age1pq1...)
```

### `lockbox info`
Inspect unencrypted header metadata (format version, size, recipient types, scrypt work factor, and SSH key fingerprints) without decrypting.

```sh
lockbox info secrets.lbx
```

### `lockbox shred`
Overwrite regular files with ChaCha8 random bytes (`fsync` after each pass), truncate to 0, rename 3× to random hex, and unlink. Handles read-only files and subdirectories, never follows symlinks, and refuses `/`, `$HOME`, drive roots, and mount points.

```sh
lockbox shred old-secrets/ --passes 3
```

---

## Public-Key, SSH, GitHub & Post-Quantum Encryption

Because `lockbox` uses `filippo.io/age`, you can encrypt vaults to one or many recipients without sharing a password:

```sh
# Encrypt to your own post-quantum key
lockbox keygen --pq -o pq.key
lockbox lock dossier/ -r age1pq1... -i pq.key --shred

# Encrypt directly to a GitHub user's SSH keys
lockbox lock handoff/ -r github:NPCmillionaire

# Encrypt to multiple recipients (anyone listed can unlock)
lockbox lock shared/ \
  -r age1alice... \
  -r ~/.ssh/id_ed25519.pub \
  -R team-keys.txt

# Unlock with an SSH private key or age identity file (or set LOCKBOX_IDENTITY)
lockbox unlock shared.lbx -i ~/.ssh/id_ed25519
```

> **Note:** Post-quantum hybrid recipients (`age1pq1...`) cannot be mixed with classical recipients in the same vault (`age` enforces this to preserve post-quantum security).

---

## Zero-Knowledge Sharing (`share` & `fetch`)

When you run `lockbox share <folder>`, `lockbox` seals it with a **fresh one-time X25519 key** and appends the secret key after `#` in the URL fragment:

```
https://host/file.lbx#AGE-SECRET-KEY-1...
                     └─ never sent to the server in HTTP requests
```

When you share an **existing `.lbx` file**, `lockbox` uploads or serves it as-is without embedding a key — the recipient must enter the passphrase or supply `-i <key>`.

### Transport Modes (`--via`)

| Mode | Command | Best For |
|---|---|---|
| **`litterbox`** *(default)* | `lockbox share docs/ --expire 24h [--qr]` | Quick internet drop (auto-deletes in `1h`/`12h`/`24h`/`72h`, max 1 GiB) |
| **`local`** | `lockbox share docs/ --via local [--downloads 1]` | Phone/laptop LAN transfer — prints CLI URL, **browser decryptor URL**, and **scannable terminal QR code** |
| **`html`** | `lockbox share docs/ --via html -o drop.html` | **Zero-server offline drop** — embeds ciphertext in a self-contained HTML page; send file + key on separate channels |
| **`url`** | `lockbox share docs/ --via url --put-url '<presigned-put>' [--get-url '<get>']` | Your own S3, Cloudflare R2, Backblaze B2, or WebDAV server |
| **`tailscale`** | `lockbox share docs/ --via tailscale` | Private sharing across your Tailscale tailnet (auto-detects MagicDNS / `100.x` IP) |
| **`tor`** | `lockbox share docs/ --via tor` | Anonymous transfer via an ephemeral Tor v3 `.onion` service (requires local Tor `ControlPort`, default `127.0.0.1:9051`) |

### In-Browser Zero-Knowledge Decryptor
Both `--via local` (and `tailscale`/`tor`) and `--via html` serve a **100% self-contained HTML page** with zero CDN requests and pure-JS cryptography (SHA-256, HMAC, HKDF, X25519, ChaCha20-Poly1305, Bech32, native `DecompressionStream('gzip')`, and TAR reader). Because it does not rely on `window.crypto.subtle`, it works everywhere — including phones scanning a QR code over plain `http://192.168.x.x` LAN and `file:///.../drop.html` opened offline.

### Fetching over Tor
`lockbox fetch` respects standard `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment variables:

```sh
ALL_PROXY=socks5h://127.0.0.1:9050 lockbox fetch 'http://<id>.onion/<tok>.lbx#AGE-SECRET-KEY-1...'
```

---

## Making a USB Lockbox

### The quick way: `lockbox drive`

Sealing and the unlock kit are separate. Use either one, or both:

```sh
lockbox drive                        # list mounted drives and what's on them
lockbox drive seal USB --gen         # everything on USB → USB/USB.lbx, verified, originals shredded
lockbox drive seal USB --keep        # same, but keep the originals
lockbox drive kit USB                # lockbox for macOS, Linux, Windows + launchers + README
lockbox drive seal USB --gen --kit   # both
lockbox drive status USB             # vaults, kit, anything still unsealed
```

`drive seal` builds the vault on your computer first (it's ciphertext, so that's safe), copies it onto the drive and checks the copy's hash, and only then shreds the originals. If the drive is too full for both, it shreds first and keeps the vault safe in your temp folder if the copy fails. System files (`.Spotlight-V100`, `System Volume Information`, …), existing vaults and the kit are left alone. You type the drive's name to confirm; your system drive and home folder are refused.

`drive kit` copies the running lockbox and downloads the other platforms from the matching GitHub release, checking each against the release's `checksums.txt`. Use `--offline` to copy only this computer's build.

> Files that were stored on a flash drive as plaintext may survive in old blocks even after shredding. For long-held secrets, seal the drive, copy the vault off, reformat the drive, and copy the vault back. Data you lock straight onto the drive (below) never has this problem.

### Hidden stash (two passphrases)

`lockbox stash` makes one file of random-looking bytes with two volumes inside: a **decoy** and a **secret**, each behind its own passphrase. Whichever passphrase you type decides which volume opens, and nothing in the file shows that a second volume exists.

```sh
lockbox stash create USB --decoy ~/vacation --secret ~/real   # sizes: --size 8G --hidden 3G
lockbox stash ls   /Volumes/USB/~WRL1234.tmp
lockbox stash open /Volumes/USB/~WRL1234.tmp -o ./out
lockbox stash put  /Volumes/USB/~WRL1234.tmp ./newfiles        # replaces that volume's contents
lockbox stash find USB                                          # if you forget the file's name
```

Writing to the decoy asks for the secret passphrase too, so the secret volume can't be overwritten by accident. `put` rewrites a volume in place: if it's interrupted, that volume's contents are lost, so keep a backup. Stashes are lockbox's own format, so plain `age` can't open them.

### Key file (second factor)

`lockbox keyfile create USB` writes a random key file. Passing `--keyfile <path>` (or setting `LOCKBOX_KEYFILE`) on any command mixes it into the passphrase, so the passphrase alone opens nothing. Anyone who copies the file has that factor. A vault locked with a key file **can't be opened by the plain `age` tool**, and losing the file loses the vault, so back it up.

### Guard (dead-man switch)

`lockbox guard arm USB` runs in the background. If the stick is removed or swapped, or the disarm PIN is typed wrong too many times, it clears the clipboard and destroys open `lockbox open` sessions on this computer. With `--wipe <path>` it also shreds that path, and with `--poweroff` it shuts the computer down. `--new-drives` triggers when any other drive appears. Stand it down with `lockbox guard disarm` (asks for the PIN). A normal logout or shutdown only clears the clipboard. `SIGKILL` or power loss defeats it. Try `--test` first: it reports what it would do and destroys nothing.

### The manual way

Turn any standard USB flash drive into a **self-contained, cross-platform cold-storage vault** that works on macOS, Linux, and Windows with zero software pre-installed — and stays decryptable decades from now with standard `age`.

### Step 1 — Choose & Format the USB Drive

Use **exFAT** so the drive mounts natively read/write on macOS, Linux, and Windows without extra drivers (and supports vaults larger than 4 GiB, unlike FAT32):

- **macOS (Disk Utility or Terminal):**
  ```sh
  diskutil list
  # Replace diskN with your USB drive (double-check before running!)
  diskutil eraseDisk ExFAT LOCKBOX MBRFormat /dev/diskN
  ```
- **Linux:**
  ```sh
  lsblk
  sudo mkfs.exfat -n LOCKBOX /dev/sdX1
  ```
- **Windows:** Right-click the drive in Explorer → **Format** → File system: **exFAT**, Volume label: `LOCKBOX`.

### Step 2 — Install the Cross-Platform Lockbox Kit onto the USB

From the `lockbox` repository, run one command targeting your mounted USB drive:

```sh
# macOS
make usb DEST=/Volumes/LOCKBOX

# Linux
make usb DEST=/media/$USER/LOCKBOX
```

This cross-compiles static binaries for all 7 targets and creates a clean, self-documenting layout on the drive:

```text
LOCKBOX/
├── lockbox/
│   ├── README.txt                      # Offline quick-reference & emergency age command
│   ├── lockbox.sh                      # Auto-detecting launcher for macOS & Linux
│   └── bin/
│       ├── lockbox-darwin-arm64        # Apple Silicon Macs
│       ├── lockbox-darwin-amd64        # Intel Macs
│       ├── lockbox-linux-amd64         # Linux x86_64
│       ├── lockbox-linux-arm64         # Linux ARM64 (Raspberry Pi 4/5, servers)
│       ├── lockbox-linux-arm           # Linux 32-bit ARM (Raspberry Pi Zero/3)
│       ├── lockbox-windows-amd64.exe   # Windows x64
│       └── lockbox-windows-arm64.exe   # Windows ARM64
└── vaults/                             # Store your encrypted .lbx archives here
```

### Step 3 — Seal Your Data Directly Into the USB Vault

> **Golden Rule of Flash Storage OPSEC:** **Never** copy unencrypted files onto the USB drive and then lock/shred them there. Flash controllers use wear-leveling, so old plaintext blocks can linger on flash chips even after overwriting. Always encrypt from your trusted machine **directly into** `vaults/*.lbx` on the USB drive so plaintext never touches the USB stick.

**Option A — Memorable Diceware Passphrase (best for pure offline recovery):**
```sh
lockbox lock ~/Documents/cold-storage/ \
  -o /Volumes/LOCKBOX/vaults/cold-storage.lbx \
  --gen --gen-words 6 \
  --exclude '.DS_Store' --exclude 'Thumbs.db'
```
Write the generated 6-word passphrase (e.g. `acorn-cedar-fjord-maple-prism-zebra`) on archival paper / metal backup and store it separately from the USB drive.

**Option B — Post-Quantum Hardware/Air-Gapped Keypair (`--pq`):**
```sh
# Generate a post-quantum keypair kept in a separate safe / password manager (NOT on the same USB!)
lockbox keygen --pq -o ~/safe/usb-vault-pq.key

# Lock directly onto the USB drive and verify with your key
lockbox lock ~/Documents/cold-storage/ \
  -o /Volumes/LOCKBOX/vaults/cold-storage.lbx \
  -r age1pq1... \
  -i ~/safe/usb-vault-pq.key
```

### Step 4 — Verify the USB Vault Before Unplugging

Test that the binary **on the USB drive itself** can read and verify your vault without extracting plaintext to disk:

```sh
/Volumes/LOCKBOX/lockbox/lockbox.sh info /Volumes/LOCKBOX/vaults/cold-storage.lbx
/Volumes/LOCKBOX/lockbox/lockbox.sh ls   /Volumes/LOCKBOX/vaults/cold-storage.lbx
/Volumes/LOCKBOX/lockbox/lockbox.sh verify /Volumes/LOCKBOX/vaults/cold-storage.lbx   # decrypts every byte, writes nothing
```

Then safely eject the drive (`diskutil eject /Volumes/LOCKBOX` on macOS or `umount` on Linux).

### Step 5 — Using Your USB Lockbox Anywhere (Even on Borrowed Machines)

When you plug the drive into any macOS, Linux, or Windows computer:

- **Peek at a single file without leaving plaintext on the host disk:**
  ```sh
  # macOS / Linux
  /Volumes/LOCKBOX/lockbox/lockbox.sh cat /Volumes/LOCKBOX/vaults/cold-storage.lbx recovery-codes.txt

  # Windows PowerShell
  E:\lockbox\bin\lockbox-windows-amd64.exe cat E:\vaults\cold-storage.lbx recovery-codes.txt
  ```
- **Extract into RAM (`/dev/shm` on Linux) or a temporary directory, then shred when done:**
  ```sh
  /Volumes/LOCKBOX/lockbox/lockbox.sh unlock /Volumes/LOCKBOX/vaults/cold-storage.lbx -o /dev/shm/work
  # ...when finished:
  /Volumes/LOCKBOX/lockbox/lockbox.sh shred /dev/shm/work -y
  ```
- **Rotate the USB vault's passphrase in place** (no plaintext touches disk):
  ```sh
  /Volumes/LOCKBOX/lockbox/lockbox.sh rekey /Volumes/LOCKBOX/vaults/cold-storage.lbx --gen
  ```
- **Emergency recovery even if every binary on the USB is gone:**
  Any machine with the standard [`age`](https://age-encryption.org) CLI installed can recover your vault forever:
  ```sh
  age -d /Volumes/LOCKBOX/vaults/cold-storage.lbx | tar xz
  ```

### USB Lockbox Checklist
- [ ] Formatted drive as **exFAT** (`LOCKBOX`)
- [ ] Ran `lockbox drive kit` (or `make usb DEST=...`) to install macOS/Linux/Windows binaries + `README.txt`
- [ ] Encrypted directly to `vaults/*.lbx` (plaintext never copied to the USB)
- [ ] Wrote passphrase / recovery key on paper stored **separately** from the USB drive
- [ ] Verified with `lockbox.sh verify vaults/*.lbx` before ejecting
- [ ] Kept a second identical USB copy off-site (3-2-1 backup rule)

---

## Security Model & Caveats

- **Cryptography:** Delegates all encryption to [`filippo.io/age`](https://github.com/FiloSottile/age) (ChaCha20-Poly1305 STREAM, scrypt for passphrases, X25519, ML-KEM-768+X25519 post-quantum hybrid, and SSH Ed25519/RSA).
- **Archive sanitization:** Strips local `UID`/`GID`/`Uname`/`Gname` from tar headers and zeros gzip header `ModTime`/`OS`.
- **Untrusted `fetch` / `unlock` defenses:** Rejects absolute paths, `..` traversal, multi-root archives, absolute or vault-escaping symlinks, non-`age` responses (checked on the first 21 bytes before saving), oversized downloads, and decompression bombs (default 10 GiB cap).
- **Shredding on SSDs / APFS / USB flash:** Modern flash drives and copy-on-write filesystems (APFS, Btrfs, ZFS) may retain old physical blocks despite in-place overwrites. Full-disk encryption + encrypting sensitive files into `.lbx` *first* is the reliable defense; `shred` is best-effort hygiene.
- **Automation env vars:** `LOCKBOX_PASSPHRASE`, `LOCKBOX_NEW_PASSPHRASE` (for `rekey`), `LOCKBOX_IDENTITY` (path or raw `AGE-SECRET-KEY-...`), `LOCKBOX_SSH_PASSPHRASE`, `TOR_CONTROL_ADDR`, `TOR_CONTROL_PASSWORD`.

---

## License

[MIT](LICENSE)
