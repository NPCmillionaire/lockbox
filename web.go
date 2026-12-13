package main

import (
	"encoding/base64"
	"fmt"
	"html"
	"os"
	"strings"
)

// renderWebReceiver returns a completely self-contained HTML page (zero CDN,
// zero external scripts, works offline and over plain HTTP LAN) that decrypts
// an age v1 X25519 .lbx vault entirely in the browser using the #AGE-SECRET-KEY
// fragment (or a pasted key), decompresses the tar.gz, lists every file, and
// offers one-click downloads.
//
// If embeddedBase64 is non-empty, the ciphertext is embedded directly inside
// the HTML page (offline drop mode: `--via html`). Otherwise, the page fetches
// blobURL (local server mode: `--via local`).
func renderWebReceiver(blobURL, embeddedBase64, label string) string {
	safeLabel := html.EscapeString(label)
	safeURL := html.EscapeString(blobURL)
	var dataTag string
	if embeddedBase64 != "" {
		dataTag = fmt.Sprintf(`<script id="lbx-data" type="text/plain">%s</script>`, embeddedBase64)
	}
	return strings.NewReplacer(
		"__TITLE__", safeLabel,
		"__BLOB_URL__", safeURL,
		"__EMBEDDED_TAG__", dataTag,
	).Replace(webReceiverTemplate)
}

func writeHTMLDrop(blobPath, outPath, label string) error {
	raw, err := os.ReadFile(blobPath)
	if err != nil {
		return err
	}
	page := renderWebReceiver("", base64.StdEncoding.EncodeToString(raw), label)
	return os.WriteFile(outPath, []byte(page), 0o644)
}

const webReceiverTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>lockbox — __TITLE__</title>
<style>
  :root{--bg:#0b0d10;--card:#14181f;--border:#252c37;--fg:#e6edf3;--muted:#8b949e;--accent:#34d399;--err:#f87171}
  *{box-sizing:border-box}
  body{margin:0;padding:24px 16px;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
  .wrap{max-width:720px;margin:0 auto}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px 22px;margin-bottom:16px}
  h1{margin:0 0 6px;font-size:20px;display:flex;align-items:center;gap:8px}
  .badge{font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;background:#0d2e23;color:var(--accent);border:1px solid #165942}
  .muted{color:var(--muted);font-size:13px;margin:0}
  .status{margin-top:14px;padding:10px 12px;border-radius:8px;background:#0f1318;border:1px solid var(--border);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
  .status.err{border-color:#7f1d1d;color:var(--err)}
  .row{display:flex;gap:8px;margin-top:14px}
  input[type=password],input[type=text]{flex:1;padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:#0b0d10;color:var(--fg);font-family:ui-monospace,monospace;font-size:13px}
  button,.btn{appearance:none;border:0;border-radius:8px;padding:10px 14px;background:var(--accent);color:#041a12;font-weight:600;font-size:13px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:6px}
  button.sec,.btn.sec{background:#1f2631;color:var(--fg);border:1px solid var(--border)}
  table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13px}
  th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--border)}
  th{color:var(--muted);font-weight:500}
  td.sz{text-align:right;font-family:ui-monospace,monospace;color:var(--muted);white-space:nowrap}
  td.act{text-align:right;white-space:nowrap}
  .hide{display:none}
  .toolbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>lockbox <span class="badge">zero-knowledge</span></h1>
    <p class="muted">Decryption runs 100% in your browser. The secret key in the URL fragment (<code>#…</code>) is never sent to any server.</p>
    <div id="key-box" class="row hide">
      <input id="key-input" type="password" placeholder="Paste AGE-SECRET-KEY-1…">
      <button id="unlock-btn" type="button">Decrypt</button>
    </div>
    <div id="status" class="status">Initializing…</div>
  </div>

  <div id="files-card" class="card hide">
    <div class="toolbar">
      <div><strong id="summary">Files</strong></div>
      <a id="dl-archive" class="btn sec" download="vault.tar.gz">Download .tar.gz</a>
    </div>
    <table>
      <thead><tr><th>File</th><th style="text-align:right">Size</th><th></th></tr></thead>
      <tbody id="file-list"></tbody>
    </table>
  </div>
</div>
__EMBEDDED_TAG__
<script>
"use strict";
const BLOB_URL = "__BLOB_URL__";

// --- Pure-JS SHA-256 / HMAC-SHA256 / HKDF-SHA256 (works on HTTP LAN & file://) ---
const SHA_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);
function sha256(msg) {
  const l = msg.length, bitLen = l * 8;
  const padLen = ((l + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);
  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i*4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i-15]>>>7)|(w[i-15]<<25)) ^ ((w[i-15]>>>18)|(w[i-15]<<14)) ^ (w[i-15]>>>3);
      const s1 = ((w[i-2]>>>17)|(w[i-2]<<15)) ^ ((w[i-2]>>>19)|(w[i-2]<<13)) ^ (w[i-2]>>>10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
      const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
    }
    h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
    h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
  }
  const out = new Uint8Array(32), odv = new DataView(out.buffer);
  [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v,i)=>odv.setUint32(i*4, v, false));
  return out;
}
function hmacSha256(key, data) {
  let k = key.length > 64 ? sha256(key) : key;
  const ipad = new Uint8Array(64 + data.length), opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) { const b = i < k.length ? k[i] : 0; ipad[i] = b ^ 0x36; opad[i] = b ^ 0x5c; }
  ipad.set(data, 64);
  opad.set(sha256(ipad), 64);
  return sha256(opad);
}
function hkdfSha256(ikm, salt, info, len) {
  const prk = hmacSha256(salt.length ? salt : new Uint8Array(32), ikm);
  const out = new Uint8Array(len);
  let prev = new Uint8Array(0), pos = 0, ctr = 1;
  while (pos < len) {
    const buf = new Uint8Array(prev.length + info.length + 1);
    buf.set(prev, 0); buf.set(info, prev.length); buf[buf.length - 1] = ctr++;
    prev = hmacSha256(prk, buf);
    out.set(prev.subarray(0, Math.min(prev.length, len - pos)), pos);
    pos += prev.length;
  }
  return out;
}

// --- Pure-JS X25519 (RFC 7748 Montgomery ladder using BigInt) ---
const P25519 = (1n << 255n) - 19n;
function modP(x) { const r = x % P25519; return r >= 0n ? r : r + P25519; }
function invP(a) {
  let r = 1n, b = modP(a), e = P25519 - 2n;
  while (e > 0n) { if (e & 1n) r = (r * b) % P25519; b = (b * b) % P25519; e >>= 1n; }
  return r;
}
function leBytesToBig(b) { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; }
function bigToLe32(v) { const out = new Uint8Array(32); for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; }
function x25519(scalarBytes, pointBytes) {
  const k = new Uint8Array(scalarBytes);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;
  const uBytes = new Uint8Array(pointBytes);
  uBytes[31] &= 127;
  const kBig = leBytesToBig(k), x1 = leBytesToBig(uBytes) % P25519;
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const kt = (kBig >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = modP(x2 + z2), AA = modP(A * A), B = modP(x2 - z2), BB = modP(B * B);
    const E = modP(AA - BB), C = modP(x3 + z3), D = modP(x3 - z3);
    const DA = modP(D * A), CB = modP(C * B);
    x3 = modP((DA + CB) * (DA + CB));
    z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + 121665n * E));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return bigToLe32(modP(x2 * invP(z2)));
}
const X25519_BASE = new Uint8Array(32); X25519_BASE[0] = 9;

// --- Pure-JS ChaCha20-Poly1305 (RFC 8439) ---
function rotl32(v, n) { return ((v << n) | (v >>> (32 - n))) >>> 0; }
function chachaBlock(key, counter, nonce) {
  const s = new Uint32Array(16), kdv = new DataView(key.buffer, key.byteOffset, 32), ndv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  s[0]=0x61707865; s[1]=0x3320646e; s[2]=0x79622d32; s[3]=0x6b206574;
  for (let i=0;i<8;i++) s[4+i] = kdv.getUint32(i*4, true);
  s[12] = counter >>> 0;
  for (let i=0;i<3;i++) s[13+i] = ndv.getUint32(i*4, true);
  const w = new Uint32Array(s);
  const qr = (a,b,c,d)=>{
    w[a]=(w[a]+w[b])>>>0; w[d]=rotl32(w[d]^w[a],16);
    w[c]=(w[c]+w[d])>>>0; w[b]=rotl32(w[b]^w[c],12);
    w[a]=(w[a]+w[b])>>>0; w[d]=rotl32(w[d]^w[a],8);
    w[c]=(w[c]+w[d])>>>0; w[b]=rotl32(w[b]^w[c],7);
  };
  for (let i=0;i<10;i++) {
    qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15);
    qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14);
  }
  const out = new Uint8Array(64), odv = new DataView(out.buffer);
  for (let i=0;i<16;i++) odv.setUint32(i*4, (w[i]+s[i])>>>0, true);
  return out;
}
function poly1305(key, msg) {
  const rBytes = new Uint8Array(key.subarray(0, 16));
  rBytes[3]&=15; rBytes[7]&=15; rBytes[11]&=15; rBytes[15]&=15;
  rBytes[4]&=252; rBytes[8]&=252; rBytes[12]&=252;
  const r = leBytesToBig(rBytes), s = leBytesToBig(key.subarray(16, 32));
  const P = (1n << 130n) - 5n;
  let a = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length));
    let n = leBytesToBig(chunk) | (1n << BigInt(chunk.length * 8));
    a = ((a + n) * r) % P;
  }
  a = (a + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i=0;i<16;i++) { tag[i] = Number(a & 0xffn); a >>= 8n; }
  return tag;
}
function chacha20Poly1305Open(key, nonce, ctWithTag) {
  if (ctWithTag.length < 16) throw new Error("ciphertext truncated");
  const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const polyKey = chachaBlock(key, 0, nonce).subarray(0, 32);
  const pad = (16 - (ct.length % 16)) % 16;
  const macData = new Uint8Array(ct.length + pad + 16);
  macData.set(ct, 0);
  const mdv = new DataView(macData.buffer);
  mdv.setUint32(ct.length + pad + 8, ct.length >>> 0, true);
  mdv.setUint32(ct.length + pad + 12, Math.floor(ct.length / 0x100000000), true);
  const calc = poly1305(polyKey, macData);
  let diff = 0;
  for (let i=0;i<16;i++) diff |= calc[i] ^ tag[i];
  if (diff !== 0) throw new Error("authentication failed (wrong key or tampered data)");
  const pt = new Uint8Array(ct.length);
  for (let off = 0, ctr = 1; off < ct.length; off += 64, ctr++) {
    const ks = chachaBlock(key, ctr, nonce);
    const n = Math.min(64, ct.length - off);
    for (let i=0;i<n;i++) pt[off+i] = ct[off+i] ^ ks[i];
  }
  return pt;
}

// --- Bech32 decoder for AGE-SECRET-KEY-1... ---
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32Decode(str) {
  const s = str.trim().toLowerCase();
  const sep = s.lastIndexOf("1");
  if (sep < 1 || sep + 7 > s.length) throw new Error("invalid age secret key");
  const hrp = s.slice(0, sep);
  const vals = [];
  for (let i = sep + 1; i < s.length; i++) {
    const idx = BECH32_CHARSET.indexOf(s[i]);
    if (idx < 0) throw new Error("invalid bech32 character");
    vals.push(idx);
  }
  // Verify checksum.
  const polymod = (arr) => {
    const GEN = [0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];
    let chk = 1;
    for (const v of arr) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i=0;i<5;i++) if ((top >>> i) & 1) chk ^= GEN[i];
    }
    return chk;
  };
  const exp = [];
  for (let i=0;i<hrp.length;i++) exp.push(hrp.charCodeAt(i) >> 5);
  exp.push(0);
  for (let i=0;i<hrp.length;i++) exp.push(hrp.charCodeAt(i) & 31);
  if (polymod(exp.concat(vals)) !== 1) throw new Error("bad key checksum");
  const data = vals.slice(0, -6);
  let acc = 0, bits = 0, out = [];
  for (const v of data) {
    acc = (acc << 5) | v; bits += 5;
    while (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
  }
  return { hrp, bytes: new Uint8Array(out) };
}
function b64NoPadDecode(s) {
  let p = s.trim();
  while (p.length % 4) p += "=";
  const bin = atob(p);
  const out = new Uint8Array(bin.length);
  for (let i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
  return out;
}

// --- age v1 X25519 decryptor ---
const TE = new TextEncoder(), TD = new TextDecoder();
function decryptAgeX25519(cipherBytes, keyStr) {
  const dec = bech32Decode(keyStr);
  if (dec.hrp !== "age-secret-key-" || dec.bytes.length !== 32) throw new Error("expected AGE-SECRET-KEY-1…");
  const secretKey = dec.bytes;
  const ourPub = x25519(secretKey, X25519_BASE);

  // Locate header end ("--- <mac>\n").
  let pos = 0, lines = [], headerNoMacEnd = -1, macB64 = "";
  while (pos < cipherBytes.length) {
    const nl = cipherBytes.indexOf(0x0a, pos);
    if (nl < 0) throw new Error("malformed age header");
    const line = TD.decode(cipherBytes.subarray(pos, nl));
    if (line.startsWith("--- ")) {
      headerNoMacEnd = pos + 3;
      macB64 = line.slice(4);
      pos = nl + 1;
      break;
    }
    lines.push(line);
    pos = nl + 1;
  }
  if (headerNoMacEnd < 0 || lines[0] !== "age-encryption.org/v1") throw new Error("not an age v1 lockbox file");

  // Parse X25519 stanzas and unwrap fileKey.
  let fileKey = null;
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i].startsWith("-> ")) continue;
    const parts = lines[i].slice(3).split(" ");
    let bodyLines = [];
    while (i + 1 < lines.length && !lines[i + 1].startsWith("-> ")) {
      bodyLines.push(lines[++i]);
    }
    if (parts[0] === "X25519" && parts.length === 2) {
      const ephemPub = b64NoPadDecode(parts[1]);
      const wrapped = b64NoPadDecode(bodyLines.join(""));
      const shared = x25519(secretKey, ephemPub);
      const salt = new Uint8Array(64);
      salt.set(ephemPub, 0); salt.set(ourPub, 32);
      const wrapKey = hkdfSha256(shared, salt, TE.encode("age-encryption.org/v1/X25519"), 32);
      try {
        fileKey = chacha20Poly1305Open(wrapKey, new Uint8Array(12), wrapped);
        break;
      } catch (_) {}
    }
  }
  if (!fileKey) throw new Error("key does not match this lockbox");

  // Verify header MAC.
  const hmacKey = hkdfSha256(fileKey, new Uint8Array(0), TE.encode("header"), 32);
  const wantMac = hmacSha256(hmacKey, cipherBytes.subarray(0, headerNoMacEnd));
  const gotMac = b64NoPadDecode(macB64);
  if (gotMac.length !== wantMac.length) throw new Error("header MAC mismatch");
  let macDiff = 0;
  for (let i=0;i<wantMac.length;i++) macDiff |= wantMac[i] ^ gotMac[i];
  if (macDiff !== 0) throw new Error("header MAC verification failed");

  // Decrypt STREAM payload.
  const payloadNonce = cipherBytes.subarray(pos, pos + 16);
  const payload = cipherBytes.subarray(pos + 16);
  const streamKey = hkdfSha256(fileKey, payloadNonce, TE.encode("payload"), 32);
  const ENC_CHUNK = 65536 + 16;
  const chunks = [];
  let totalLen = 0, idx = 0;
  for (let off = 0; off < payload.length; off += ENC_CHUNK, idx++) {
    const end = Math.min(off + ENC_CHUNK, payload.length);
    const isLast = (end === payload.length);
    const nonce = new Uint8Array(12);
    let c = idx;
    for (let j = 10; j >= 0 && c > 0; j--) { nonce[j] = c & 0xff; c = Math.floor(c / 256); }
    if (isLast) nonce[11] = 1;
    const pt = chacha20Poly1305Open(streamKey, nonce, payload.subarray(off, end));
    chunks.push(pt);
    totalLen += pt.length;
  }
  const out = new Uint8Array(totalLen);
  let woff = 0;
  for (const ch of chunks) { out.set(ch, woff); woff += ch.length; }
  return out;
}

// --- Gunzip + Tar parser ---
async function gunzip(bytes) {
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
function parseTar(bytes) {
  const files = [];
  let off = 0, paxPath = null;
  const readStr = (start, len) => {
    let end = start;
    while (end < start + len && bytes[end] !== 0) end++;
    return TD.decode(bytes.subarray(start, end));
  };
  while (off + 512 <= bytes.length) {
    let allZero = true;
    for (let i=0;i<512;i++) if (bytes[off+i] !== 0) { allZero = false; break; }
    if (allZero) break;
    const name = readStr(off, 100);
    const prefix = readStr(off + 345, 155);
    const sizeOct = readStr(off + 124, 12).trim();
    const size = parseInt(sizeOct || "0", 8) || 0;
    const type = String.fromCharCode(bytes[off + 156]);
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    const nextOff = dataStart + Math.ceil(size / 512) * 512;
    if (type === "x") {
      const pax = TD.decode(bytes.subarray(dataStart, dataEnd));
      const m = pax.match(/\d+ path=([^\n]+)\n/);
      if (m) paxPath = m[1];
    } else if (type === "0" || type === "\0") {
      const fullName = paxPath || (prefix ? prefix + "/" + name : name);
      paxPath = null;
      files.push({ name: fullName, size, data: bytes.subarray(dataStart, dataEnd) });
    } else {
      paxPath = null;
    }
    off = nextOff;
  }
  return files;
}

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  const u = ["KiB","MiB","GiB"]; let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(1) + " " + u[i];
}

// --- UI wiring ---
const statusEl = document.getElementById("status");
const keyBox = document.getElementById("key-box");
const keyInput = document.getElementById("key-input");
const filesCard = document.getElementById("files-card");
const fileList = document.getElementById("file-list");
const summaryEl = document.getElementById("summary");
const dlArchive = document.getElementById("dl-archive");

function setStatus(msg, isErr) {
  statusEl.textContent = msg;
  statusEl.className = "status" + (isErr ? " err" : "");
}

let cachedCipher = null;
async function loadCiphertext() {
  if (cachedCipher) return cachedCipher;
  const embedded = document.getElementById("lbx-data");
  if (embedded) {
    setStatus("Decoding embedded encrypted vault…");
    cachedCipher = b64NoPadDecode(embedded.textContent);
    return cachedCipher;
  }
  setStatus("Downloading encrypted vault…");
  const resp = await fetch(BLOB_URL);
  if (!resp.ok) throw new Error("Download failed (" + resp.status + " — link may have expired)");
  cachedCipher = new Uint8Array(await resp.arrayBuffer());
  return cachedCipher;
}

async function runDecrypt(keyStr) {
  try {
    const ct = await loadCiphertext();
    setStatus("Decrypting (" + fmtBytes(ct.length) + ") in browser…");
    const tgz = decryptAgeX25519(ct, keyStr);
    const archiveURL = URL.createObjectURL(new Blob([tgz], { type: "application/gzip" }));
    dlArchive.href = archiveURL;

    setStatus("Unpacking archive…");
    const tar = await gunzip(tgz);
    const files = parseTar(tar);
    fileList.innerHTML = "";
    let total = 0;
    for (const f of files) {
      total += f.size;
      const tr = document.createElement("tr");
      const tdName = document.createElement("td"); tdName.textContent = f.name;
      const tdSz = document.createElement("td"); tdSz.className = "sz"; tdSz.textContent = fmtBytes(f.size);
      const tdAct = document.createElement("td"); tdAct.className = "act";
      const a = document.createElement("a");
      a.className = "btn";
      a.textContent = "Download";
      a.download = f.name.split("/").pop() || "file";
      a.href = URL.createObjectURL(new Blob([f.data]));
      tdAct.appendChild(a);
      tr.append(tdName, tdSz, tdAct);
      fileList.appendChild(tr);
    }
    summaryEl.textContent = files.length + " file" + (files.length === 1 ? "" : "s") + " (" + fmtBytes(total) + ")";
    filesCard.classList.remove("hide");
    keyBox.classList.add("hide");
    setStatus("Decrypted and verified locally.");
  } catch (e) {
    setStatus("Error: " + (e && e.message ? e.message : String(e)), true);
    keyBox.classList.remove("hide");
  }
}

document.getElementById("unlock-btn").addEventListener("click", () => runDecrypt(keyInput.value));
keyInput.addEventListener("keydown", (e) => { if (e.key === "Enter") runDecrypt(keyInput.value); });

const frag = decodeURIComponent((window.location.hash || "").replace(/^#/, "")).trim();
if (frag.startsWith("AGE-SECRET-KEY-1")) {
  runDecrypt(frag);
} else {
  keyBox.classList.remove("hide");
  setStatus("Enter the secret key to decrypt this vault locally.");
}
</script>
</body>
</html>
`
