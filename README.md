# lockbox

Encrypt a folder into one `.lbx` file, shred originals, and share by link.

```
lockbox lock   secrets/ --gen --shred   # -> secrets.lbx, original destroyed after verify
lockbox unlock secrets.lbx
lockbox shred  old-stuff/ --passes 3
lockbox share  secrets/                 # uploads encrypted copy, prints link with key
lockbox share  secrets/ --via local     # serves from this machine, stops after 1 download
lockbox share  secrets.lbx              # shares the vault; recipient needs the passphrase
lockbox fetch  '<link>'
lockbox info   secrets.lbx
```

- **Encryption:** [age](https://age-encryption.org) (ChaCha20-Poly1305; scrypt for passphrases). Files are compatible with the `age` CLI: `age -d secrets.lbx | tar xz`.
- **Lock is verified:** the new `.lbx` is decrypted and checked before the original is touched.
- **Share links:** a fresh one-time key goes after `#` in the link. That part is never sent to the server, so the host only sees ciphertext. `--via litterbox` uses litterbox.catbox.moe (auto-deletes after `--expire`, max 1 GB).
- **Shred:** overwrites with random data N times (fsync each pass), truncates, renames, deletes. Doesn't follow symlinks; refuses `/`, `$HOME` and drive roots.
  Caveat: on SSDs, USB flash and APFS the drive may keep old copies of blocks, so overwriting can't be guaranteed. Encrypting first is what protects you.
- **USB:** `make usb DEST=/Volumes/DRIVE` puts macOS and Linux binaries on the drive.
