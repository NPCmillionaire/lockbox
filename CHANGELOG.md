# changelog

release notes for each version are on [GitHub Releases](https://github.com/legitbizXYZ/lockbox/releases).

## Unreleased

- `lockbox guard arm|status|disarm`: usbkill-style dead-man switch that runs in the background; removing or swapping the USB stick (or, optionally, any new drive, or too many wrong PINs) destroys open vault sessions, clears the clipboard, and can shred paths or power off. Disarm needs a PIN

- `lockbox keyfile create` and global `--keyfile` / `$LOCKBOX_KEYFILE`: use a key file (e.g. on a USB stick) as a second factor; with a stash it applies to the secret volume only
- `hardware/pico`: planning note for a Raspberry Pi Pico hardware token

- `lockbox stash`: deniable USB container with a decoy volume and a secret volume, each behind its own passphrase/PIN

- interactive app: run `lockbox` with no arguments (or `lockbox ui`) to lock, unlock, peek, share, fetch, rekey, create keys and shred from a full-screen menu with a file picker
- `lockbox <command> -h` prints that command's flags and examples; unknown commands suggest the closest match
- clearer output: coloured status lines, real progress bars (including shred), plain-language errors with hints
- `lockbox ls` and the app sanitise file names from vaults so they can't inject terminal escape codes
- local/tailscale/tor shares: the browser link also works with `lockbox fetch`, so there's one link to send
- `share --via html` refuses to overwrite an existing file
- config file (`~/.config/lockbox/config`) with `lockbox config list|get|set|unset|edit|path` and a Settings screen in the app: theme, accent colour, colour mode, ASCII symbols, passphrase/shred/share defaults, default identity
- `lockbox status [dir] [-r]` lists vaults and flags plaintext originals still on disk; `lock` prints a sealed summary with ◆ vault / ◇ original / ∅ shredded markers
- unlocking a key-locked vault uses `keys.identity` or explains that it needs `-i`, instead of asking for a passphrase that can't work
- `lockbox drive [list|status|seal|kit]`: seal everything on a USB drive into one verified vault, and/or install the cross-platform unlock kit (downloads checked against the release's `checksums.txt`); also a Drive screen in the app
- `lockbox open`: edit sessions in a private temp folder (`/dev/shm` on Linux), re-locked only if changed, then shredded; Edit screen in the app
- `lockbox add` / `lockbox rm`: change a vault's contents without unlocking it to disk; `a` / `x` in the app's Peek screen
- `lockbox cat --clip [--clear N]`: copy a secret to the clipboard and clear it afterwards (only if it's still ours); `c` in the app's file viewer
- `lockbox verify`: fully decrypt and check vaults without writing anything
- guard hardening: requests to the background guard need a token from its private state file, so other local users or programs can't trigger it with wrong PINs; a drive must be missing for 3 checks in a row before it fires; a plain kill (logout/shutdown) only clears the clipboard
- `lockbox open`: if the files change while they're being re-locked, the vault isn't replaced

## v1.0.0

first tagged release.

- `.lbx` vaults (age v1): lock, unlock, inspect and rekey in memory
- passphrase, public-key, post-quantum and SSH recipients, including `github:<user>`
- shred originals after locking
- zero-knowledge share links with QR code and in-browser decryptor
- `make usb`: portable cross-platform USB lockbox
- prebuilt binaries for macOS, Linux and Windows, `.deb` and `.rpm`, Homebrew and AUR
