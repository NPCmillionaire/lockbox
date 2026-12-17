# lockbox-pico: a hardware second factor (planning note)

Status: **idea / not started.** This directory is the first hardware project
for lockbox and is scoped to ONE function: be the "something you have" factor
that today is a keyfile on a USB stick (`lockbox keyfile create`, `--keyfile`).

## Why

A keyfile on a flash drive can be copied silently. A Raspberry Pi Pico (RP2040)
or Pico 2 (RP2350) can hold the secret and only ever answer challenges, so the
secret never has to sit in a copyable file.

## Scope (v0, only this)

- Pico enumerates as a USB device and stores one 32-byte secret.
- Host asks it for a response to a challenge; lockbox mixes that response into
  the passphrase exactly where `mixKeyfile` is called today.
- Physical presence: BOOTSEL/button press (or a GPIO button) required per use.
- Out of scope for now: FIDO2/WebAuthn, PIV, OpenPGP, multiple slots, PIN retry
  counters, secure boot.

## Approach options

| Option | Effort | Notes |
|---|---|---|
| A. Custom firmware (Pico SDK or TinyUSB, USB HID or CDC) with HMAC-SHA256 challenge-response | Small | Fits scope best. Host side is a new `--token` source next to `--keyfile`. |
| B. [pico-fido](https://github.com/polhenarejos/pico-fido) | Tiny to try | Real FIDO2 with `hmac-secret`; usable with age FIDO2 plugins. Larger than our scope. |
| C. OpenSK on nRF52840 | Medium | Different board; skip for the Pico project. |

Plan: prototype A; keep B as the fallback.

## Honest limits

- RP2040 has **no secure element** and no secure boot. Anyone with physical
  access can dump flash and read the secret. RP2350 adds secure boot and OTP,
  which can lock debug and make the secret harder to extract; prefer Pico 2.
- So this is better than a copyable file (no casual cloning) but weaker than a
  YubiKey or Nitrokey. Treat it as a learning project / backup key.
- Always keep a recovery path (backup of the secret, stored offline); a lost
  token must not mean lost data.

## Design sketch

1. `lockbox token init`: generate secret on host, provision to Pico, print a
   backup code.
2. Challenge: `SHA256("lockbox-token-v1" || salt-from-vault-or-stash)`.
3. Response: `HMAC-SHA256(secret, challenge)`, released on button press.
4. Host mixes response like the keyfile digest. Header/salt stays public;
   nothing about the token is stored in the clear except which factor was used
   (for stash, not even that).

## Parts / next steps

- [ ] Buy Pico 2 (RP2350) + a tactile button
- [ ] Hello-world USB device with Pico SDK, blink on request
- [ ] HMAC-SHA256 on device (mbedTLS from SDK)
- [ ] Host prototype in Go (`--token`) using USB HID
- [ ] Try pico-fido and compare
- [ ] Enable RP2350 secure boot + debug lock; document the result

## Future version of lockbox

A later lockbox release can take `--token` anywhere `--keyfile` works, and a
stash secret volume can require the token. Keep the host interface identical to
the keyfile so one code path (`mixKeyfile`) handles both.
