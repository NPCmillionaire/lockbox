package main

// Drive mode: seal everything on a USB stick (or any folder) into one vault on
// that drive, and/or install the cross-platform unlock kit onto it. The two are
// independent: `lockbox drive seal` and `lockbox drive kit`.

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"filippo.io/age"
)

type driveInfo struct {
	path        string
	name        string
	free, total uint64
}

const kitDir = "lockbox"

// Top-level names on a drive that are never sealed or shredded.
var driveSkipNames = map[string]bool{
	".Spotlight-V100": true, ".fseventsd": true, ".Trashes": true, ".TemporaryItems": true,
	".DocumentRevisions-V100": true, ".DS_Store": true, "System Volume Information": true,
	"$RECYCLE.BIN": true, ".apdisk": true, ".VolumeIcon.icns": true,
}

// driveSkip reports whether a top-level entry stays out of the drive vault:
// OS metadata, existing vaults, and the lockbox kit.
func driveSkip(root, name string, isDir bool) bool {
	switch {
	case driveSkipNames[name], strings.HasPrefix(name, "._"):
		return true
	case !isDir && strings.EqualFold(filepath.Ext(name), ext):
		return true
	case isDir && name == kitDir:
		_, err := os.Stat(filepath.Join(root, kitDir, "bin"))
		return err == nil
	}
	return false
}

// resolveDrive accepts a path or a drive's name ("USB", "E:").
func resolveDrive(arg string) (string, error) {
	if st, err := os.Stat(arg); err == nil {
		if !st.IsDir() {
			return "", fmt.Errorf("%s isn't a drive or folder", arg)
		}
		abs, err := filepath.Abs(arg)
		if err != nil {
			return "", err
		}
		return abs, checkDriveRoot(abs)
	}
	for _, d := range listDrives() {
		if strings.EqualFold(d.name, arg) || strings.EqualFold(strings.TrimRight(d.path, `\/`), strings.TrimRight(arg, `\/`)) {
			return d.path, checkDriveRoot(d.path)
		}
	}
	return "", withHint(fmt.Errorf("no drive or folder called %q", arg), "run 'lockbox drive' to list mounted drives")
}

func checkDriveRoot(abs string) error {
	home, _ := os.UserHomeDir()
	clean := filepath.Clean(abs)
	switch {
	case isSystemDrive(clean):
		return fmt.Errorf("refusing to use %s: that's your system drive", abs)
	case home != "" && (clean == filepath.Clean(home) || strings.HasPrefix(filepath.Clean(home)+string(filepath.Separator), clean+string(filepath.Separator))):
		return fmt.Errorf("refusing to use %s: it contains your home folder", abs)
	}
	return nil
}

func driveName(root string) string {
	n := filepath.Base(filepath.Clean(root))
	if v := filepath.VolumeName(root); v != "" && (n == `\` || n == "." || n == v) {
		n = strings.TrimSuffix(v, ":") + "-drive"
	}
	if n == "" || n == "/" {
		n = "drive"
	}
	return n
}

// ---- sealing ----

type drivePlan struct {
	root  string
	vault string   // where the vault will live on the drive
	items []string // top-level entries that get sealed (and shredded)
	files int
	bytes int64
}

func planDrive(root, vaultName string) (*drivePlan, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	if vaultName == "" {
		vaultName = driveName(root) + ext
	}
	p := &drivePlan{root: root, vault: uniquePath(filepath.Join(root, filepath.Base(vaultName)))}
	for _, e := range ents {
		if driveSkip(root, e.Name(), e.IsDir()) {
			continue
		}
		item := filepath.Join(root, e.Name())
		p.items = append(p.items, item)
		_ = walkSource(item, archiveOptions{}, func(_ string, _ string, info os.FileInfo) error {
			if info.Mode().IsRegular() {
				p.files++
				p.bytes += info.Size()
			}
			return nil
		})
	}
	return p, nil
}

func (p *drivePlan) opts() archiveOptions {
	return archiveOptions{Skip: func(rel string, isDir bool) bool {
		return !strings.Contains(rel, "/") && driveSkip(p.root, rel, isDir)
	}}
}

// sealDrive builds the vault off-drive (it's ciphertext, so that's safe),
// then puts it on the drive and shreds the originals. When there's room, the
// vault is copied first so originals are only destroyed after it's in place.
func sealDrive(p *drivePlan, recips []age.Recipient, verify []age.Identity, shred bool, passes int, pb *progressBar, step func(string)) error {
	if len(p.items) == 0 {
		return errors.New("nothing to seal on this drive")
	}
	if shred && len(verify) == 0 {
		return withHint(errors.New("a public-key vault can't be test-decrypted without its private key, so the originals won't be shredded"),
			"pass -i <private key> to verify first, or --keep to leave the originals")
	}
	stage, err := os.MkdirTemp("", "lockbox-drive-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, filepath.Base(p.vault))

	step("Encrypting and verifying")
	opts := p.opts()
	opts.Progress = pb
	pb.Reset("encrypting", p.bytes)
	if err := sealTo(p.root, staged, recips, verify, opts); err != nil {
		return err
	}
	size := fileSize(staged)
	free, _ := diskSpace(p.root)
	const margin = 4 << 20

	place := func() error {
		step("Copying the vault onto the drive")
		pb.Reset("copying", size)
		return copyVerified(staged, p.vault, pb)
	}
	destroy := func() error {
		step("Shredding the originals")
		pb.Reset("shredding", p.bytes*int64(passes))
		for _, it := range p.items {
			plan, err := planShred(it)
			if err == nil {
				err = plan.run(passes, pb)
			}
			if err != nil {
				return fmt.Errorf("shredding %s: %w", it, err)
			}
		}
		return nil
	}

	switch {
	case uint64(size)+margin <= free:
		if err := place(); err != nil {
			return err
		}
		if shred {
			return destroy()
		}
		return nil
	case !shred:
		return fmt.Errorf("the vault (%s) doesn't fit next to the originals (%s free); seal without --keep, or free some space", humanBytes(size), humanBytes(int64(free)))
	case uint64(size)+margin > free+uint64(p.bytes):
		return fmt.Errorf("the vault (%s) won't fit on the drive even after removing the originals", humanBytes(size))
	}
	// Tight on space: shred first, then place. Keep the staged vault if the
	// copy fails so nothing is lost.
	if err := destroy(); err != nil {
		return err
	}
	if err := place(); err != nil {
		keep := filepath.Join(os.TempDir(), filepath.Base(p.vault))
		keep = uniquePath(keep)
		if rerr := os.Rename(staged, keep); rerr == nil {
			return fmt.Errorf("couldn't copy the vault onto the drive (%v); it's safe at %s", err, keep)
		}
		return err
	}
	return nil
}

// copyVerified copies src to dst via a temp file, checks the copy's hash and
// renames it into place.
func copyVerified(src, dst string, pb *progressBar) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockbox-copy-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), &progressReader{r: in, pb: pb}); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		tmp.Close()
		return err
	}
	h2 := sha256.New()
	if _, err := io.Copy(h2, tmp); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if !bytes.Equal(h.Sum(nil), h2.Sum(nil)) {
		return errors.New("the copy on the drive doesn't match; the drive may be failing")
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists", dst)
	}
	return os.Rename(tmp.Name(), dst)
}

// ---- unlock kit ----

type kitTarget struct{ goos, goarch, asset string }

var kitTargets = []kitTarget{
	{"darwin", "arm64", "darwin_arm64"}, {"darwin", "amd64", "darwin_amd64"},
	{"linux", "amd64", "linux_amd64"}, {"linux", "arm64", "linux_arm64"}, {"linux", "arm", "linux_armv7"},
	{"windows", "amd64", "windows_amd64"}, {"windows", "arm64", "windows_arm64"},
}

func (t kitTarget) file() string {
	n := "lockbox-" + t.goos + "-" + t.goarch
	if t.goos == "windows" {
		n += ".exe"
	}
	return n
}

const releaseRepo = "legitbizXYZ/lockbox"

// installKit puts lockbox for every OS onto the drive with launchers and an
// offline README. This binary is copied as-is; the others come from the
// GitHub release and are checked against its checksums.txt.
func installKit(root string, offline bool, pb *progressBar, step func(string)) (installed []string, notes []string, err error) {
	bin := filepath.Join(root, kitDir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return nil, nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	mine := kitTarget{runtime.GOOS, runtime.GOARCH, ""}
	step("Copying lockbox for this computer")
	if err := writeFileAtomic(filepath.Join(bin, mine.file()), func(w io.Writer) error {
		f, err := os.Open(self)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}, 0o755); err != nil {
		return nil, nil, err
	}
	installed = append(installed, mine.file())

	if offline {
		notes = append(notes, "offline: only this computer's binary was installed")
	} else {
		tag, err := kitReleaseTag()
		if err != nil {
			notes = append(notes, "couldn't reach GitHub ("+err.Error()+"); only this computer's binary was installed")
		} else {
			if version == "dev" {
				notes = append(notes, "this is a dev build; other platforms get release "+tag)
			}
			sums, err := fetchChecksums(tag)
			if err != nil {
				notes = append(notes, "couldn't fetch checksums ("+err.Error()+"); skipped other platforms")
			}
			for _, t := range kitTargets {
				if sums == nil || (t.goos == mine.goos && t.goarch == mine.goarch) {
					continue
				}
				step("Downloading lockbox for " + t.goos + "/" + t.goarch)
				if err := downloadKitBinary(tag, t, sums, filepath.Join(bin, t.file()), pb); err != nil {
					notes = append(notes, t.goos+"/"+t.goarch+": "+err.Error())
					continue
				}
				installed = append(installed, t.file())
			}
		}
	}

	step("Writing launchers and README")
	files := map[string]string{
		"lockbox.sh":  kitShellLauncher,
		"lockbox.cmd": kitCmdLauncher,
		"README.txt":  strings.ReplaceAll(kitReadme, "DRIVE", driveName(root)),
	}
	for name, body := range files {
		mode := os.FileMode(0o644)
		if name == "lockbox.sh" {
			mode = 0o755
		}
		if err := writeFileAtomic(filepath.Join(root, kitDir, name), func(w io.Writer) error {
			_, err := io.WriteString(w, body)
			return err
		}, mode); err != nil {
			return installed, notes, err
		}
	}
	return installed, notes, nil
}

func writeFileAtomic(dst string, fill func(io.Writer) error, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockbox-kit-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := fill(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	_ = os.Chmod(tmp.Name(), mode)
	_ = os.Remove(dst)
	return os.Rename(tmp.Name(), dst)
}

func kitReleaseTag() (string, error) {
	if version != "dev" {
		return "v" + strings.TrimPrefix(version, "v"), nil
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+releaseRepo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "lockbox/"+version)
	resp, err := newHTTPClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub said %s", resp.Status)
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil || rel.TagName == "" {
		return "", errors.New("unexpected release info")
	}
	return rel.TagName, nil
}

func releaseGet(tag, asset string, max int64, pb *progressBar) ([]byte, error) {
	u := "https://github.com/" + releaseRepo + "/releases/download/" + tag + "/" + asset
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("User-Agent", "lockbox/"+version)
	resp, err := newHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", asset, resp.Status)
	}
	if pb != nil {
		pb.Reset("downloading", resp.ContentLength)
	}
	b, err := io.ReadAll(io.LimitReader(&progressReader{r: resp.Body, pb: pb}, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is unexpectedly large", asset)
	}
	return b, nil
}

func fetchChecksums(tag string) (map[string]string, error) {
	b, err := releaseGet(tag, "checksums.txt", 1<<20, nil)
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 {
			sums[f[1]] = strings.ToLower(f[0])
		}
	}
	return sums, nil
}

func downloadKitBinary(tag string, t kitTarget, sums map[string]string, dst string, pb *progressBar) error {
	v := strings.TrimPrefix(tag, "v")
	asset := "lockbox_" + v + "_" + t.asset + ".tar.gz"
	if t.goos == "windows" {
		asset = strings.TrimSuffix(asset, ".tar.gz") + ".zip"
	}
	want, ok := sums[asset]
	if !ok {
		return fmt.Errorf("%s isn't listed in checksums.txt", asset)
	}
	data, err := releaseGet(tag, asset, 64<<20, pb)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s failed its checksum; not installed", asset)
	}
	name := "lockbox"
	if t.goos == "windows" {
		name += ".exe"
	}
	bin, err := extractBinary(data, asset, name)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, func(w io.Writer) error { _, err := w.Write(bin); return err }, 0o755)
}

func extractBinary(data []byte, asset, name string) ([]byte, error) {
	if strings.HasSuffix(asset, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == name {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 128<<20))
			}
		}
		return nil, fmt.Errorf("%s not found in %s", name, asset)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s not found in %s", name, asset)
		}
		if filepath.Base(hdr.Name) == name && hdr.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 128<<20))
		}
	}
}

const kitShellLauncher = `#!/usr/bin/env sh
# Runs the right lockbox for this computer (macOS / Linux).
set -e
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OS=$(uname -s | tr "[:upper:]" "[:lower:]")
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  armv7*|armhf) ARCH=arm ;;
esac
exec "$DIR/bin/lockbox-$OS-$ARCH" "$@"
`

const kitCmdLauncher = "@echo off\r\n" +
	"rem Runs the right lockbox for this Windows computer.\r\n" +
	"set ARCH=amd64\r\n" +
	"if /I \"%PROCESSOR_ARCHITECTURE%\"==\"ARM64\" set ARCH=arm64\r\n" +
	"\"%~dp0bin\\lockbox-windows-%ARCH%.exe\" %*\r\n"

const kitReadme = `LOCKBOX UNLOCK KIT
==================

This drive carries lockbox for macOS, Linux and Windows, so you can open
the vault(s) on it from almost any computer. Nothing needs installing.

The vault is the .lbx file at the top of the drive.

macOS / Linux (open a terminal in this folder):
  ./lockbox.sh                      interactive app
  ./lockbox.sh ls  ../DRIVE.lbx     list what's inside
  ./lockbox.sh unlock ../DRIVE.lbx -o /some/folder

Windows (PowerShell or cmd in this folder):
  .\lockbox.cmd                     interactive app
  .\lockbox.cmd unlock ..\DRIVE.lbx -o C:\some\folder

Without lockbox at all, any machine with the standard age tool can open it:
  age -d DRIVE.lbx | tar xz

Unlocking onto someone else's computer leaves the files there. Prefer
"lockbox ls" / "lockbox cat" to read in memory, or unlock to another USB.
`

// ---- status & listing ----

type driveState struct {
	vaults     []vaultStatus
	kit        []string
	loose      int // top-level items that aren't sealed
	looseBytes int64
}

func inspectDrive(root string) driveState {
	var s driveState
	s.vaults, _ = scanVaults(root, false)
	if ents, err := os.ReadDir(filepath.Join(root, kitDir, "bin")); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "lockbox-") {
				s.kit = append(s.kit, strings.TrimSuffix(strings.TrimPrefix(e.Name(), "lockbox-"), ".exe"))
			}
		}
	}
	if p, err := planDrive(root, "x"+ext); err == nil {
		s.loose, s.looseBytes = len(p.items), p.bytes
	}
	return s
}

func (s driveState) summary() string {
	var parts []string
	switch len(s.vaults) {
	case 0:
		parts = append(parts, "no vault")
	case 1:
		parts = append(parts, glyph.vault+" 1 vault")
	default:
		parts = append(parts, fmt.Sprintf("%s %d vaults", glyph.vault, len(s.vaults)))
	}
	if s.loose > 0 {
		parts = append(parts, fmt.Sprintf("%s %d unsealed item%s", glyph.twin, s.loose, plural(s.loose)))
	}
	if len(s.kit) > 0 {
		parts = append(parts, fmt.Sprintf("kit (%d OS builds)", len(s.kit)))
	}
	return strings.Join(parts, " · ")
}

// ---- lockbox drive ----

func cmdDrive(args []string) error {
	sub := "list"
	if len(args) > 0 && (!strings.HasPrefix(args[0], "-") || args[0] == "-h" || args[0] == "--help") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list", "ls":
		return driveList()
	case "status":
		return driveStatusCmd(args)
	case "seal":
		return driveSealCmd(args)
	case "kit":
		return driveKitCmd(args)
	case "-h", "--help", "help":
		_, err := parse(newFlags("drive"), []string{"-h"}, 0)
		return err
	}
	return &usageError{"drive", fmt.Sprintf("unknown drive command %q (list, status, seal, kit)", sub)}
}

func driveList() error {
	drives := listDrives()
	if len(drives) == 0 {
		fmt.Fprintf(os.Stderr, "%s no external drives found\n", pe.paint(sDim, glyph.file))
		hintf("plug one in, or point at any folder: lockbox drive status <path>")
		return nil
	}
	nameW := 0
	for _, d := range drives {
		nameW = max(nameW, len([]rune(d.name)))
	}
	for _, d := range drives {
		st := inspectDrive(d.path)
		fmt.Printf("%s  %s  %s\n",
			po.paint(sFG+";1", padRight(cleanText(d.name), nameW)),
			po.paint(sDim, fmt.Sprintf("%9s free of %-9s", humanBytes(int64(d.free)), humanBytes(int64(d.total)))),
			po.paint(sMuted, st.summary()))
	}
	hintf("lockbox drive seal <name>  ·  lockbox drive kit <name>")
	return nil
}

func driveStatusCmd(args []string) error {
	fs := newFlags("drive")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	st := inspectDrive(root)
	free, total := diskSpace(root)
	fmt.Printf("%s %s\n", po.paint(sFG+";1", cleanText(root)), po.paint(sDim, fmt.Sprintf("· %s free of %s", humanBytes(int64(free)), humanBytes(int64(total)))))
	for _, v := range st.vaults {
		fmt.Printf("  %s %s  %s\n", po.paint(sAccent, glyph.vault), filepath.Base(v.path), po.paint(sDim, v.kind+" · "+humanBytes(v.size)))
	}
	if st.loose > 0 {
		fmt.Printf("  %s %s\n", po.paint(sWarn, glyph.twin), po.paint(sWarn, fmt.Sprintf("%d unsealed item%s (%s)", st.loose, plural(st.loose), humanBytes(st.looseBytes))))
	}
	if len(st.kit) > 0 {
		fmt.Printf("  %s %s\n", po.paint(sAccent, glyph.ok), "unlock kit: "+strings.Join(st.kit, ", "))
	} else {
		fmt.Printf("  %s %s\n", po.paint(sDim, glyph.file), po.paint(sDim, "no unlock kit (lockbox drive kit "+pos[0]+")"))
	}
	return nil
}

func driveKitCmd(args []string) error {
	fs := newFlags("drive")
	offline := fs.Bool("offline", false, "only copy this computer's lockbox (no download)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	return runKitCLI(root, *offline)
}

func runKitCLI(root string, offline bool) error {
	pb := newProgress("kit", 0)
	installed, notes, err := installKit(root, offline, pb, func(s string) { pb.Finish(); stepf("%s", s) })
	pb.Finish()
	if err != nil {
		return err
	}
	okf("unlock kit installed in %s %s", em(filepath.Join(root, kitDir)), pe.paint(sDim, fmt.Sprintf("(%d builds)", len(installed))))
	for _, n := range notes {
		warnf("%s", n)
	}
	return nil
}

func driveSealCmd(args []string) error {
	fs := newFlags("drive")
	out := fs.String("o", "", "vault `name` on the drive (default <drive>.lbx)")
	kit := fs.Bool("kit", false, "also install the unlock kit")
	offline := fs.Bool("offline", false, "with --kit: only copy this computer's lockbox")
	keep := fs.Bool("keep", false, "keep the originals (don't shred)")
	gen := fs.Bool("gen", cfg.boolean("lock.generate"), "generate a strong Diceware passphrase")
	genWords := fs.Int("gen-words", cfg.integer("lock.words"), "`N` words for --gen")
	passes := fs.Int("passes", cfg.integer("lock.passes"), "overwrite `N` passes when shredding")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	var recArgs, recFiles, idFiles stringSlice
	fs.Var(&recArgs, "r", "lock to a public `key` (repeatable)")
	fs.Var(&recFiles, "R", "lock to every key in `file` (repeatable)")
	fs.Var(&idFiles, "i", "private `key` to test-decrypt a public-key vault before shredding")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	root, err := resolveDrive(pos[0])
	if err != nil {
		return err
	}
	plan, err := planDrive(root, *out)
	if err != nil {
		return err
	}
	if len(plan.items) == 0 {
		okf("nothing to seal on %s %s", em(root), pe.paint(sDim, "(only vaults, the kit and system files)"))
		if *kit {
			return runKitCLI(root, *offline)
		}
		return nil
	}
	name := driveName(root)
	action := fmt.Sprintf("and shred the originals (%d pass%s)", *passes, map[bool]string{true: "", false: "es"}[*passes == 1])
	if *keep {
		action = "and keep the originals"
	}
	stepf("seal %d files (%s) on %s into %s %s", plan.files, humanBytes(plan.bytes), em(name), em(filepath.Base(plan.vault)), action)
	if !*yes {
		if !*keep {
			hintf("%s", strings.ReplaceAll(shredNote, "\n      ", "\n  "))
		}
		fmt.Fprintf(os.Stderr, "%s Type %s to continue: ", pe.paint(sWarn, glyph.ask), em(name))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != name {
			return errors.New("aborted; nothing was changed")
		}
	}

	var recips []age.Recipient
	var verify []age.Identity
	if len(recArgs) > 0 || len(recFiles) > 0 {
		if recips, err = collectRecipients(recArgs, recFiles); err != nil {
			return err
		}
		if verify, err = loadIdentities(idFiles); err != nil {
			return err
		}
	} else {
		pass, err := newPassphrase(*gen, false, *genWords, "Your drive passphrase", "Passphrase: ", "Confirm:    ", "LOCKBOX_PASSPHRASE")
		if err != nil {
			return err
		}
		r, id, err := passKeys(pass)
		if err != nil {
			return err
		}
		recips, verify = []age.Recipient{r}, []age.Identity{id}
	}

	pb := newProgress("sealing", 0)
	err = sealDrive(plan, recips, verify, !*keep, *passes, pb, func(s string) { pb.Finish(); stepf("%s", s) })
	pb.Finish()
	if err != nil {
		return err
	}
	okf("sealed %s %s %s %s", em(name), pe.paint(sDim, glyph.arrow), em(plan.vault), pe.paint(sDim, "· "+humanBytes(fileSize(plan.vault))+" · verified"))
	if *keep {
		originalLine(name, false)
	} else {
		originalLine(name, true)
		hintf("flash drives can keep old copies of blocks; for old secrets, copy the vault off, reformat the drive, and copy it back")
	}
	if *kit {
		return runKitCLI(root, *offline)
	}
	hintf("add the unlock kit so it opens anywhere: lockbox drive kit %s", pos[0])
	return nil
}
