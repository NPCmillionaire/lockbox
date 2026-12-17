package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMaxExtractBytes int64 = 10 << 30 // 10 GiB decompression bomb guard
	defaultMaxExtractFiles int   = 100_000
)

type archiveOptions struct {
	Excludes     []string
	UseGitignore bool
	Progress     *progressBar
	// Skip, if set, drops entries (relSlash is relative to the source root).
	Skip func(relSlash string, isDir bool) bool
}

type extractOptions struct {
	MaxBytes  int64
	MaxFiles  int
	OnlyFiles []string
	Progress  *progressBar
}

type archiveEntry struct {
	Name     string
	Size     int64
	Mode     fs.FileMode
	ModTime  time.Time
	Typeflag byte
	Linkname string
}

type ignoreRule struct {
	baseDir  string // slash-separated relative dir where .gitignore lives
	pattern  string
	dirOnly  bool
	negate   bool
	anchored bool
}

func loadGitignore(dir, relDir string) []ignoreRule {
	f, err := os.Open(filepath.Join(dir, ".gitignore"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var rules []ignoreRule
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := ignoreRule{baseDir: relDir}
		if strings.HasPrefix(line, "!") {
			r.negate = true
			line = line[1:]
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		if strings.HasPrefix(line, "/") {
			r.anchored = true
			line = strings.TrimPrefix(line, "/")
		} else if strings.Contains(line, "/") {
			r.anchored = true
		}
		if line == "" {
			continue
		}
		r.pattern = line
		rules = append(rules, r)
	}
	return rules
}

func matchIgnoreRules(rules []ignoreRule, relSlash string, isDir bool) bool {
	ignored := false
	for _, r := range rules {
		if r.dirOnly && !isDir {
			continue
		}
		sub := relSlash
		if r.baseDir != "" && r.baseDir != "." {
			prefix := r.baseDir + "/"
			if !strings.HasPrefix(relSlash, prefix) {
				continue
			}
			sub = strings.TrimPrefix(relSlash, prefix)
		}
		matched := false
		if r.anchored {
			matched = globMatch(r.pattern, sub)
		} else {
			matched = globMatch(r.pattern, path.Base(sub)) || globMatch(r.pattern, sub)
		}
		if matched {
			ignored = !r.negate
		}
	}
	return ignored
}

// globMatch matches pattern against name supporting '*' and '**'.
func globMatch(pattern, name string) bool {
	if !strings.Contains(pattern, "**") {
		ok, _ := path.Match(pattern, name)
		return ok
	}
	parts := strings.Split(pattern, "**")
	if len(parts) == 2 {
		pre := strings.TrimSuffix(parts[0], "/")
		suf := strings.TrimPrefix(parts[1], "/")
		if pre != "" && !strings.HasPrefix(name, pre) {
			return false
		}
		if suf == "" {
			return true
		}
		if ok, _ := path.Match(suf, path.Base(name)); ok {
			return true
		}
		if ok, _ := path.Match(suf, strings.TrimPrefix(strings.TrimPrefix(name, pre), "/")); ok {
			return true
		}
	}
	ok, _ := path.Match(strings.ReplaceAll(pattern, "**", "*"), name)
	return ok
}

func matchesExclude(excludes []string, relSlash string, isDir bool) bool {
	base := path.Base(relSlash)
	for _, pat := range excludes {
		p := strings.TrimSuffix(filepath.ToSlash(pat), "/")
		if p == "" {
			continue
		}
		if strings.HasSuffix(pat, "/") && !isDir {
			continue
		}
		if strings.Contains(p, "/") {
			if globMatch(p, relSlash) {
				return true
			}
		} else {
			if globMatch(p, base) || globMatch(p, relSlash) {
				return true
			}
		}
	}
	return false
}

// walkSource traverses src applying exclude and .gitignore filters.
func walkSource(src string, opts archiveOptions, fn func(p, relSlash string, info os.FileInfo) error) error {
	src = filepath.Clean(src)
	var gitRules []ignoreRule
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash != "." {
			if opts.Skip != nil && opts.Skip(relSlash, d.IsDir()) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if matchesExclude(opts.Excludes, relSlash, d.IsDir()) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if opts.UseGitignore && matchIgnoreRules(gitRules, relSlash, d.IsDir()) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if opts.UseGitignore && d.IsDir() {
			if more := loadGitignore(p, relSlash); len(more) > 0 {
				gitRules = append(gitRules, more...)
			}
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fn(p, relSlash, info)
	})
}

// writeArchive streams src (a directory or single file) as a tar.gz into w.
// Entries are stored under src's base name so unlocking recreates it.
func writeArchive(w io.Writer, src string, opts archiveOptions) error {
	src = filepath.Clean(src)
	gz := newGzipWriter(w)
	tw := tar.NewWriter(gz)
	if err := appendTree(tw, src, filepath.Base(src), opts); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func newGzipWriter(w io.Writer) *gzip.Writer {
	gz := gzip.NewWriter(w)
	// Strip host OS and wall-clock timestamp from gzip header.
	gz.Header.ModTime = time.Unix(0, 0)
	gz.Header.OS = 255
	return gz
}

// appendTree writes src (a directory or file) into tw with entry names under
// prefix (a slash path, e.g. "proj" or "proj/docs/new").
func appendTree(tw *tar.Writer, src, prefix string, opts archiveOptions) error {
	base := prefix
	return walkSource(src, opts, func(p, relSlash string, info os.FileInfo) error {
		mode := info.Mode()
		if !mode.IsRegular() && !mode.IsDir() && mode&fs.ModeSymlink == 0 {
			fmt.Fprintf(notices, "skipping special file: %s\n", p)
			return nil
		}
		var link string
		if mode&fs.ModeSymlink != 0 {
			var err error
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		if relSlash == "." {
			hdr.Name = base
		} else {
			hdr.Name = path.Join(base, relSlash)
		}
		if info.IsDir() {
			hdr.Name += "/"
		}
		// Don't leak local account names into the archive.
		hdr.Uname, hdr.Gname, hdr.Uid, hdr.Gid = "", "", 0, 0
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if mode.IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			var r io.Reader = f
			if opts.Progress != nil {
				r = &progressReader{r: f, pb: opts.Progress}
			}
			_, err = io.Copy(tw, r)
			f.Close()
			return err
		}
		return nil
	})
}

// validateSymlinkTarget ensures a symlink inside the archive cannot escape
// rootDir (the extracted top-level directory).
func validateSymlinkTarget(rootDir, linkPath, target string) error {
	if target == "" {
		return errors.New("empty symlink target")
	}
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") || filepath.VolumeName(target) != "" {
		return fmt.Errorf("unsafe absolute symlink target %q", target)
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(linkPath), target))
	rel, err := filepath.Rel(rootDir, resolved)
	if err != nil {
		return fmt.Errorf("unsafe symlink target %q: %w", target, err)
	}
	if rel != "." && !filepath.IsLocal(rel) {
		return fmt.Errorf("symlink %q escapes vault root (resolves to %q)", target, rel)
	}
	return nil
}

func normalizeEntryMatch(entrySlash, top string, want []string) bool {
	if len(want) == 0 {
		return true
	}
	trimmed := strings.TrimPrefix(entrySlash, top+"/")
	for _, w := range want {
		w = strings.Trim(filepath.ToSlash(filepath.Clean(w)), "/")
		if w == "" {
			continue
		}
		if entrySlash == w || trimmed == w {
			return true
		}
		if strings.HasPrefix(entrySlash, w+"/") || strings.HasPrefix(trimmed, w+"/") {
			return true
		}
	}
	return false
}

// extractArchive unpacks a tar.gz stream into dest and returns the name of
// the single top-level entry. It rejects absolute paths, "..", entries
// outside the first top-level name, escaping symlinks, and decompression bombs.
// Symlinks are created last so nothing can be written through them.
func extractArchive(r io.Reader, dest string, opts extractOptions) (string, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxExtractBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxExtractFiles
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		return "", fmt.Errorf("not a lockbox archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	var top string
	type link struct{ target, path string }
	var links []link
	var totalBytes int64
	var fileCount int
	var matchedAny bool

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		fileCount++
		if fileCount > maxFiles {
			return "", fmt.Errorf("archive exceeds max entry limit (%d)", maxFiles)
		}

		cleanSlash := strings.TrimSuffix(hdr.Name, "/")
		name := filepath.FromSlash(cleanSlash)
		if name == "" || filepath.IsAbs(name) || !filepath.IsLocal(name) {
			return "", fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		first := strings.SplitN(name, string(filepath.Separator), 2)[0]
		if top == "" {
			top = first
		} else if first != top {
			return "", fmt.Errorf("archive has more than one top-level entry: %q", hdr.Name)
		}

		if len(opts.OnlyFiles) > 0 && !normalizeEntryMatch(cleanSlash, top, opts.OnlyFiles) {
			continue
		}
		matchedAny = true
		target := filepath.Join(dest, name)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return "", err
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fs.FileMode(hdr.Mode)&0o777|0o600)
			if err != nil {
				return "", err
			}
			remaining := maxBytes - totalBytes
			lr := &io.LimitedReader{R: tr, N: remaining + 1}
			var srcReader io.Reader = lr
			if opts.Progress != nil {
				srcReader = &progressReader{r: lr, pb: opts.Progress}
			}
			n, err := io.Copy(f, srcReader)
			totalBytes += n
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return "", err
			}
			if totalBytes > maxBytes {
				return "", fmt.Errorf("archive exceeds max uncompressed size (%s)", humanBytes(maxBytes))
			}
			os.Chtimes(target, hdr.ModTime, hdr.ModTime)
		case tar.TypeSymlink:
			rootDir := filepath.Join(dest, top)
			if err := validateSymlinkTarget(rootDir, target, hdr.Linkname); err != nil {
				return "", fmt.Errorf("unsafe symlink %q: %w", hdr.Name, err)
			}
			links = append(links, link{hdr.Linkname, target})
		default:
			fmt.Fprintf(notices, "skipping unsupported entry: %s\n", cleanText(hdr.Name))
		}
	}
	for _, l := range links {
		if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
			return "", err
		}
		if err := os.Symlink(l.target, l.path); err != nil {
			return "", err
		}
	}
	if top == "" {
		return "", errors.New("archive is empty")
	}
	if len(opts.OnlyFiles) > 0 && !matchedAny {
		return "", fmt.Errorf("no matching files found in vault: %s", strings.Join(opts.OnlyFiles, ", "))
	}
	return top, nil
}

// listArchive returns all entries inside a tar.gz stream without writing to disk.
func listArchive(r io.Reader) ([]archiveEntry, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a lockbox archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var entries []archiveEntry
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, archiveEntry{
			Name:     hdr.Name,
			Size:     hdr.Size,
			Mode:     fs.FileMode(hdr.Mode),
			ModTime:  hdr.ModTime,
			Typeflag: hdr.Typeflag,
			Linkname: hdr.Linkname,
		})
	}
	return entries, nil
}

// catArchive streams the single file matching want from a tar.gz archive to w.
func catArchive(r io.Reader, want string, w io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("not a lockbox archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	want = strings.Trim(filepath.ToSlash(filepath.Clean(want)), "/")
	var top string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		cleanSlash := strings.TrimSuffix(hdr.Name, "/")
		if top == "" {
			top = strings.SplitN(cleanSlash, "/", 2)[0]
		}
		trimmed := strings.TrimPrefix(cleanSlash, top+"/")
		if cleanSlash == want || trimmed == want {
			if hdr.Typeflag != tar.TypeReg {
				return fmt.Errorf("%q is not a regular file", hdr.Name)
			}
			_, err := io.Copy(w, tr)
			return err
		}
	}
	return fmt.Errorf("file %q not found in vault", want)
}

// previewArchive reads every entry of a tar.gz stream in memory, keeping up to
// perFile bytes of each regular file (and at most total bytes overall). Nothing
// is written to disk.
func previewArchive(r io.Reader, perFile, total int64) ([]archiveEntry, map[string][]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("not a lockbox archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var entries []archiveEntry
	data := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, archiveEntry{
			Name:     hdr.Name,
			Size:     hdr.Size,
			Mode:     fs.FileMode(hdr.Mode),
			ModTime:  hdr.ModTime,
			Typeflag: hdr.Typeflag,
			Linkname: hdr.Linkname,
		})
		if hdr.Typeflag == tar.TypeReg && total > 0 {
			b, err := io.ReadAll(io.LimitReader(tr, min(perFile, total)))
			if err != nil {
				return nil, nil, err
			}
			data[hdr.Name] = b
			total -= int64(len(b))
		}
	}
	return entries, data, nil
}
