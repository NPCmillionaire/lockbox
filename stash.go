package main

// Stash: a deniable, two-passphrase container for a USB drive.
//
// A stash is ONE file of uniformly random-looking bytes. It has no magic
// number, no header, no extension requirement and no stored size fields in the
// clear, so without a passphrase it is indistinguishable from random data
// (or an encrypted disk image, or a wiped-free-space file).
//
// Layout (S = file size):
//
//	[ saltA 32 | hdrA 48 | bodyA ........ | ........ bodyB | hdrB 48 | saltB 32 ]
//
// Volume A is the "decoy" volume (opens with the decoy passphrase) and volume
// B is the "secret" volume. Either passphrase opens its own volume; the other
// volume is just random bytes to it. Which one you get is decided purely by
// which passphrase decrypts a header, and a failed attempt looks exactly like
// "wrong passphrase / not a stash".
//
// Each volume: key = scrypt(passphrase, salt) -> 32 bytes header key + 32
// bytes body key. The 48-byte header is ChaCha20-Poly1305 of {payload length,
// capacity, random pad}. The body is a tar.gz split into 64 KiB ChaCha20-
// Poly1305 chunks. Everything left over is random filler that is never
// distinguishable from ciphertext.
//
// The decoy header deliberately does NOT record where the secret volume
// begins. To write to the decoy volume safely you must also supply the secret
// passphrase (so the boundary can be learned and protected).

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

const (
	stashSaltLen  = 32
	stashHdrPlain = 32
	stashHdrLen   = stashHdrPlain + chacha20poly1305.Overhead // 48
	stashEdge     = stashSaltLen + stashHdrLen                // 80
	stashChunk    = 64 << 10
	stashMinSize  = 4 << 20
	stashScryptN  = 1 << 17
)

var errStashAuth = errors.New("wrong passphrase, or not a stash container")

type stashSlot int

const (
	slotDecoy  stashSlot = 0
	slotSecret stashSlot = 1
)

func (s stashSlot) saltOff(size int64) int64 {
	if s == slotDecoy {
		return 0
	}
	return size - stashSaltLen
}

func (s stashSlot) hdrOff(size int64) int64 {
	if s == slotDecoy {
		return stashSaltLen
	}
	return size - stashEdge
}

// bodyOff is where the body begins for a volume of the given capacity.
func (s stashSlot) bodyOff(size, capacity int64) int64 {
	if s == slotDecoy {
		return stashEdge
	}
	return size - stashEdge - capacity
}

// cipherLen is the on-disk size of a payload of n plaintext bytes.
func stashCipherLen(n int64) int64 {
	chunks := (n + stashChunk - 1) / stashChunk
	return n + chunks*chacha20poly1305.Overhead
}

func stashKeys(slot stashSlot, pass string, salt []byte) (hdrKey, bodyKey []byte, err error) {
	if slot == slotSecret {
		if pass, err = mixKeyfile(pass); err != nil {
			return nil, nil, err
		}
	}
	k, err := scrypt.Key([]byte(pass), salt, stashScryptN, 8, 1, 64)
	if err != nil {
		return nil, nil, err
	}
	return k[:32], k[32:], nil
}

func stashNonce(slot stashSlot, counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	n[0] = byte(slot)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

// stashVolume is an unlocked volume.
type stashVolume struct {
	f        *os.File
	size     int64
	slot     stashSlot
	bodyKey  []byte
	payload  int64
	capacity int64 // recorded only for the secret volume
}

// openStashVolume tries the passphrase against both volumes.
func openStashVolume(f *os.File, size int64, pass string) (*stashVolume, error) {
	for _, slot := range []stashSlot{slotDecoy, slotSecret} {
		v, err := tryStashSlot(f, size, slot, pass)
		if err != nil {
			return nil, err
		}
		if v != nil {
			return v, nil
		}
	}
	return nil, errStashAuth
}

func tryStashSlot(f *os.File, size int64, slot stashSlot, pass string) (*stashVolume, error) {
	salt := make([]byte, stashSaltLen)
	if _, err := f.ReadAt(salt, slot.saltOff(size)); err != nil {
		return nil, err
	}
	hdr := make([]byte, stashHdrLen)
	if _, err := f.ReadAt(hdr, slot.hdrOff(size)); err != nil {
		return nil, err
	}
	hk, bk, err := stashKeys(slot, pass, salt)
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.New(hk)
	plain, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), hdr, nil)
	if err != nil {
		return nil, nil
	}
	v := &stashVolume{
		f: f, size: size, slot: slot, bodyKey: bk,
		payload:  int64(binary.BigEndian.Uint64(plain[0:8])),
		capacity: int64(binary.BigEndian.Uint64(plain[8:16])),
	}
	if v.payload < 0 || v.payload > size {
		return nil, errStashAuth
	}
	return v, nil
}

// bodyStart for reading: the secret volume records its capacity; the decoy's
// body always starts right after its header.
func (v *stashVolume) bodyStart() int64 {
	return v.slot.bodyOff(v.size, v.capacity)
}

func (v *stashVolume) reader() io.Reader {
	return &stashReader{v: v, off: v.bodyStart(), left: v.payload}
}

type stashReader struct {
	v    *stashVolume
	off  int64
	left int64
	ctr  uint64
	buf  []byte
}

func (r *stashReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.left == 0 {
			return 0, io.EOF
		}
		n := min(r.left, stashChunk)
		ct := make([]byte, n+chacha20poly1305.Overhead)
		if _, err := r.v.f.ReadAt(ct, r.off); err != nil {
			return 0, err
		}
		aead, _ := chacha20poly1305.New(r.v.bodyKey)
		pt, err := aead.Open(nil, stashNonce(r.v.slot, r.ctr), ct, nil)
		if err != nil {
			return 0, errors.New("stash data is corrupted")
		}
		r.buf, r.off, r.left, r.ctr = pt, r.off+int64(len(ct)), r.left-n, r.ctr+1
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// stashWriter encrypts a stream into a volume body and refuses to run past
// maxCipher bytes. Call finish to commit the new salt+header.
type stashWriter struct {
	f         *os.File
	size      int64
	slot      stashSlot
	salt      []byte
	hdrKey    []byte
	bodyKey   []byte
	capacity  int64
	off       int64
	maxCipher int64
	ctr       uint64
	buf       []byte
	payload   int64
}

func newStashWriter(f *os.File, size int64, slot stashSlot, pass string, capacity, bodyOff, maxCipher int64) (*stashWriter, error) {
	salt := make([]byte, stashSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	hk, bk, err := stashKeys(slot, pass, salt)
	if err != nil {
		return nil, err
	}
	return &stashWriter{f: f, size: size, slot: slot, salt: salt, hdrKey: hk, bodyKey: bk,
		capacity: capacity, off: bodyOff, maxCipher: maxCipher}, nil
}

func (w *stashWriter) flush(n int) error {
	aead, _ := chacha20poly1305.New(w.bodyKey)
	ct := aead.Seal(nil, stashNonce(w.slot, w.ctr), w.buf[:n], nil)
	if w.off+int64(len(ct)) > w.maxCipher {
		return errors.New("data doesn't fit in this volume")
	}
	if _, err := w.f.WriteAt(ct, w.off); err != nil {
		return err
	}
	w.off += int64(len(ct))
	w.ctr++
	w.payload += int64(n)
	return nil
}

func (w *stashWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		room := stashChunk - len(w.buf)
		c := min(room, len(p))
		w.buf = append(w.buf, p[:c]...)
		p = p[c:]
		if len(w.buf) == stashChunk {
			if err := w.flush(stashChunk); err != nil {
				return 0, err
			}
			w.buf = w.buf[:0]
		}
	}
	return total, nil
}

// finish flushes the last chunk then writes the salt and header, which is
// the commit point.
func (w *stashWriter) finish() error {
	if len(w.buf) > 0 {
		if err := w.flush(len(w.buf)); err != nil {
			return err
		}
	}
	plain := make([]byte, stashHdrPlain)
	binary.BigEndian.PutUint64(plain[0:8], uint64(w.payload))
	binary.BigEndian.PutUint64(plain[8:16], uint64(w.capacity))
	rand.Read(plain[16:])
	aead, _ := chacha20poly1305.New(w.hdrKey)
	hdr := aead.Seal(nil, make([]byte, chacha20poly1305.NonceSize), plain, nil)
	if _, err := w.f.WriteAt(hdr, w.slot.hdrOff(w.size)); err != nil {
		return err
	}
	if _, err := w.f.WriteAt(w.salt, w.slot.saltOff(w.size)); err != nil {
		return err
	}
	return w.f.Sync()
}

// ---- random fill ----

// fillRandom overwrites the whole file with keystream output. A stream
// cipher with a throwaway key is statistically indistinguishable from random
// and far faster than reading crypto/rand.
func fillRandom(f *os.File, size int64, pb *progressBar) error {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	rand.Read(key)
	rand.Read(nonce)
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	var off int64
	for off < size {
		n := int(min(int64(len(buf)), size-off))
		clear(buf[:n])
		c.XORKeyStream(buf[:n], buf[:n])
		if _, err := f.WriteAt(buf[:n], off); err != nil {
			return err
		}
		off += int64(n)
		if pb != nil {
			pb.Add(int64(n))
		}
	}
	return f.Sync()
}

// ---- archive helpers ----

// archiveBound is a safe upper bound on a tar.gz of src.
func archiveBound(src string) (int64, error) {
	var n int64 = 10240 + 1024
	err := walkSource(src, archiveOptions{}, func(p, rel string, info os.FileInfo) error {
		n += 1024
		if info.Mode().IsRegular() {
			n += info.Size()
		}
		return nil
	})
	return n + n/500 + 4096, err
}

func emptyArchive(w io.Writer) error {
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	return writeArchive(w, dir, archiveOptions{})
}

// writeStashVolume seals src (or an empty archive) into one volume.
func writeStashVolume(f *os.File, size int64, slot stashSlot, pass string, capacity, bodyOff, regionEnd int64, src string) error {
	if src != "" {
		bound, err := archiveBound(src)
		if err != nil {
			return err
		}
		if bodyOff+stashCipherLen(bound) > regionEnd {
			return fmt.Errorf("%s may not fit: the volume holds %s", src, humanBytes(regionEnd-bodyOff))
		}
	}
	w, err := newStashWriter(f, size, slot, pass, capacity, bodyOff, regionEnd)
	if err != nil {
		return err
	}
	if src == "" {
		err = emptyArchive(w)
	} else {
		err = writeArchive(w, src, archiveOptions{})
	}
	if err != nil {
		return err
	}
	return w.finish()
}

// ---- sizing ----

// parseStashSize accepts bytes, K/M/G/T suffixes, or N% of base.
func parseStashSize(s string, base int64) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if strings.HasSuffix(s, "%") {
		pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		if err != nil || pct <= 0 || pct > 100 {
			return 0, fmt.Errorf("bad size %q", s)
		}
		return int64(float64(base) * pct / 100), nil
	}
	mult := int64(1)
	for suf, m := range map[string]int64{"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40} {
		if strings.HasSuffix(s, suf+"B") {
			s = strings.TrimSuffix(s, "B")
		}
		if strings.HasSuffix(s, suf) {
			s, mult = strings.TrimSuffix(s, suf), m
			break
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("bad size %q (try 8G, 512M or 40%%)", s)
	}
	return int64(v * float64(mult)), nil
}

// niceRound rounds down to a "believable" size: whole MiB under 1 GiB,
// whole 256 MiB steps above. A random-looking odd byte count would stand out.
func niceRound(n int64) int64 {
	step := int64(1 << 20)
	if n >= 1<<30 {
		step = 256 << 20
	}
	return n / step * step
}

// randomStashName makes a boring name that blends in with temp/cache files.
func randomStashName() string {
	return fmt.Sprintf("~WRL%04d.tmp", mrand.IntN(10000))
}

// backdate gives the file an old, unremarkable timestamp.
func backdate(path string) {
	days := 60 + mrand.IntN(300)
	t := time.Now().Add(-time.Duration(days)*24*time.Hour - time.Duration(mrand.IntN(86400))*time.Second)
	os.Chtimes(path, t, t)
}

// ---- CLI ----

func cmdStash(args []string) error {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "create":
		return stashCreateCmd(args)
	case "put":
		return stashPutCmd(args)
	case "ls", "list":
		return stashLsCmd(args)
	case "open", "extract", "unlock":
		return stashOpenCmd(args)
	case "find":
		return stashFindCmd(args)
	case "", "-h", "--help", "help":
		_, err := parse(newFlags("stash"), []string{"-h"}, 0)
		return err
	}
	return &usageError{"stash", fmt.Sprintf("unknown stash command %q (create, put, ls, open, find)", sub)}
}

func stashCreateCmd(args []string) error {
	fs := newFlags("stash")
	name := fs.String("name", "", "file `name` on the drive (default: a random ~WRLnnnn.tmp)")
	sizeS := fs.String("size", "50%", "total container size: 8G, 512M, or N% of free space")
	hidS := fs.String("hidden", "45%", "secret volume size: 2G, 512M, or N% of the container")
	decoy := fs.String("decoy", "", "`folder` of harmless files for the decoy volume")
	secret := fs.String("secret", "", "`folder` of real files for the secret volume")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	free, _ := diskSpace(root)
	if free == 0 {
		return errors.New("couldn't read free space on " + root)
	}
	total, err := parseStashSize(*sizeS, int64(free))
	if err != nil {
		return err
	}
	total = niceRound(total)
	if total > int64(free)-(8<<20) {
		return fmt.Errorf("%s doesn't fit: only %s free on the drive", humanBytes(total), humanBytes(int64(free)))
	}
	hidden, err := parseStashSize(*hidS, total)
	if err != nil {
		return err
	}
	// Leave a decoy volume at least as large as the secret one is NOT required,
	// but a decoy far smaller than the container looks odd; keep it >= 25%.
	if total < stashMinSize {
		return fmt.Errorf("container too small (minimum %s)", humanBytes(stashMinSize))
	}
	decoyCap := total - 2*stashEdge - hidden
	if hidden < 1<<20 || decoyCap < 1<<20 {
		return errors.New("both volumes need at least 1 MiB; adjust --size/--hidden")
	}
	if total >= 4<<30 {
		warnf("containers of 4 GiB or more fail on FAT32 drives; use exFAT/NTFS/ext4 if the write errors out")
	}
	fname := *name
	if fname == "" {
		fname = randomStashName()
	}
	path := filepath.Join(root, filepath.Base(fname))
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	stepf("stash %s on %s: %s decoy + %s secret", em(filepath.Base(path)), em(driveName(root)), humanBytes(decoyCap), humanBytes(hidden))
	if !*yes {
		if !askYesNo("Create it?") {
			return errors.New("aborted; nothing was changed")
		}
	}
	decoyPass, err := readPassphrasePrompt("Decoy passphrase/PIN: ", "Confirm decoy:         ", true, "LOCKBOX_STASH_DECOY")
	if err != nil {
		return err
	}
	secretPass, err := readPassphrasePrompt("SECRET passphrase/PIN: ", "Confirm secret:         ", true, "LOCKBOX_STASH_SECRET")
	if err != nil {
		return err
	}
	if decoyPass == secretPass {
		return errors.New("the two passphrases must be different")
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	pb := newProgress("randomizing", total)
	err = fillRandom(f, total, pb)
	pb.Finish()
	if err != nil {
		return err
	}
	stepf("sealing decoy volume")
	if err := writeStashVolume(f, total, slotDecoy, decoyPass, 0, slotDecoy.bodyOff(total, 0), total-stashEdge-hidden, *decoy); err != nil {
		return err
	}
	stepf("sealing secret volume")
	if err := writeStashVolume(f, total, slotSecret, secretPass, hidden, slotSecret.bodyOff(total, hidden), total-stashEdge, *secret); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	backdate(path)
	ok = true
	okf("stash ready: %s", em(path))
	hintf("remember the file name: nothing in it says what it is. 'lockbox stash find %s' lists candidates if you forget", pos[0])
	return nil
}

func openStashFile(path string, rw bool) (*os.File, int64, error) {
	flag := os.O_RDONLY
	if rw {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	if st.Size() < stashMinSize {
		f.Close()
		return nil, 0, errStashAuth
	}
	return f, st.Size(), nil
}

func stashPutCmd(args []string) error {
	fs := newFlags("stash")
	unsafe := fs.Bool("unsafe", false, "writing the decoy volume without the secret passphrase (can destroy the secret volume)")
	pos, err := parse(fs, args, 2)
	if err != nil {
		return err
	}
	f, size, err := openStashFile(pos[0], true)
	if err != nil {
		return err
	}
	defer f.Close()
	pass, err := readPassphrasePrompt("Passphrase/PIN: ", "", false, "LOCKBOX_STASH_PIN")
	if err != nil {
		return err
	}
	v, err := openStashVolume(f, size, pass)
	if err != nil {
		return err
	}
	var capacity, bodyOff, regionEnd int64
	if v.slot == slotSecret {
		capacity, bodyOff, regionEnd = v.capacity, v.bodyStart(), size-stashEdge
	} else {
		bodyOff = stashEdge
		if *unsafe {
			regionEnd = size - stashEdge
			warnf("unprotected write: if the file holds a secret volume, this can overwrite it")
		} else {
			sp, err := readPassphrasePrompt("Secret passphrase (protects it from overwrite): ", "", false, "LOCKBOX_STASH_SECRET")
			if err != nil {
				return err
			}
			sv, err := tryStashSlot(f, size, slotSecret, sp)
			if err != nil {
				return err
			}
			if sv == nil {
				return errors.New("that isn't the secret passphrase; nothing was changed")
			}
			regionEnd = sv.bodyStart()
		}
	}
	stepf("replacing the contents of this volume (%s)", humanBytes(regionEnd-bodyOff))
	if err := writeStashVolume(f, size, v.slot, pass, capacity, bodyOff, regionEnd, pos[1]); err != nil {
		return err
	}
	okf("stored %s", em(pos[1]))
	return nil
}

func stashLsCmd(args []string) error {
	fs := newFlags("stash")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	f, size, err := openStashFile(pos[0], false)
	if err != nil {
		return err
	}
	defer f.Close()
	pass, err := readPassphrasePrompt("Passphrase/PIN: ", "", false, "LOCKBOX_STASH_PIN")
	if err != nil {
		return err
	}
	v, err := openStashVolume(f, size, pass)
	if err != nil {
		return err
	}
	ents, err := listArchive(v.reader())
	if err != nil {
		return err
	}
	for _, e := range ents {
		fmt.Printf("%10s  %s\n", humanBytes(e.Size), e.Name)
	}
	return nil
}

func stashOpenCmd(args []string) error {
	fs := newFlags("stash")
	out := fs.String("o", ".", "extract into this `folder`")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	f, size, err := openStashFile(pos[0], false)
	if err != nil {
		return err
	}
	defer f.Close()
	pass, err := readPassphrasePrompt("Passphrase/PIN: ", "", false, "LOCKBOX_STASH_PIN")
	if err != nil {
		return err
	}
	v, err := openStashVolume(f, size, pass)
	if err != nil {
		return err
	}
	top, err := extractArchive(v.reader(), *out, extractOptions{})
	if err != nil {
		return err
	}
	okf("extracted %s into %s", em(top), em(*out))
	return nil
}

// stashFindCmd lists files that look like stash containers: large, no known
// magic number, and uniformly random in a sample.
func stashFindCmd(args []string) error {
	fs := newFlags("stash")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	found := 0
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() < stashMinSize {
			return nil
		}
		if looksRandom(p, info.Size()) {
			fmt.Printf("%10s  %s\n", humanBytes(info.Size()), p)
			found++
		}
		return nil
	})
	if found == 0 {
		hintf("no candidates found")
	}
	return nil
}

// looksRandom samples the file: all 256 byte values near-uniformly present
// in 64 KiB and no recognizable text/zero runs.
func looksRandom(path string, size int64) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	n, _ := f.ReadAt(buf, size/2)
	if n < len(buf) {
		return false
	}
	var hist [256]float64
	for _, b := range buf {
		hist[b]++
	}
	exp := float64(len(buf)) / 256
	chi := 0.0
	for _, c := range hist {
		chi += (c - exp) * (c - exp) / exp
	}
	// 255 d.o.f.: random data sits around 255 +- 23.
	return math.Abs(chi-255) < 120
}
