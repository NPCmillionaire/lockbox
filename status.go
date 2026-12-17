package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type vaultStatus struct {
	path     string // vault path
	kind     string // how it's locked
	size     int64
	original string // plaintext twin still on disk, or ""
}

var copySuffix = regexp.MustCompile(`^(.+)-\d+$`)

// originalOf returns the plaintext file or folder a vault was made from, if
// it is still next to it (demo.lbx -> demo, demo-2.lbx -> demo).
func originalOf(vault string) string {
	base := strings.TrimSuffix(vault, filepath.Ext(vault))
	if _, err := os.Lstat(base); err == nil {
		return base
	}
	dir, name := filepath.Split(base)
	if m := copySuffix.FindStringSubmatch(name); m != nil {
		cand := filepath.Join(dir, m[1])
		if _, err := os.Lstat(cand); err == nil {
			return cand
		}
	}
	return ""
}

// scanVaults finds .lbx vaults in dir (and below it when deep).
func scanVaults(dir string, deep bool) ([]vaultStatus, error) {
	var out []vaultStatus
	add := func(p string) {
		vh, err := inspectHeader(p)
		if err != nil {
			return
		}
		out = append(out, vaultStatus{path: p, kind: vh.kind(), size: fileSize(p), original: originalOf(p)})
	}
	if !deep {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ext) {
				add(filepath.Join(dir, e.Name()))
			}
		}
		return out, nil
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable corners don't stop the scan
		}
		if d.IsDir() && p != dir && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(d.Name()), ext) {
			add(p)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, err
}

func cmdStatus(args []string) error {
	fs := newFlags("status")
	deep := fs.Bool("r", false, "look in subfolders too (skips hidden folders)")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return &usageError{"status", "status takes at most one folder"}
	}
	dir := "."
	if len(pos) == 1 {
		dir = pos[0]
	}
	vaults, err := scanVaults(dir, *deep)
	if err != nil {
		return err
	}
	if len(vaults) == 0 {
		fmt.Fprintf(os.Stderr, "%s no vaults in %s\n", pe.paint(sDim, glyph.vault), dir)
		if !*deep {
			hintf("use -r to look in subfolders")
		}
		return nil
	}
	nameW, kindW := 0, 0
	for _, v := range vaults {
		nameW = max(nameW, len([]rune(cleanText(rel(dir, v.path)))))
		kindW = max(kindW, len([]rune(v.kind)))
	}
	exposed := 0
	for _, v := range vaults {
		fmt.Printf("%s %s  %s  %s\n",
			po.paint(sAccent, glyph.vault),
			po.paint(sFG+";1", padRight(cleanText(rel(dir, v.path)), nameW)),
			po.paint(sMuted, padRight(v.kind, kindW)),
			po.paint(sDim, humanBytes(v.size)))
		if v.original != "" && cfg.boolean("look.mark-originals") {
			exposed++
			name := cleanText(rel(dir, v.original))
			if st, err := os.Stat(v.original); err == nil && st.IsDir() {
				name += "/"
			}
			fmt.Printf("  %s %s  %s\n", po.paint(sWarn, glyph.twin), po.paint(sWarn, name),
				po.paint(sDim, "original still on disk "+glyph.arrow+" lockbox shred "+v.original))
		}
	}
	summary := fmt.Sprintf("%d vault%s", len(vaults), plural(len(vaults)))
	if exposed > 0 {
		summary += fmt.Sprintf(" · %d original%s still on disk", exposed, plural(exposed))
	} else if cfg.boolean("look.mark-originals") {
		summary += " · no plaintext copies next to them"
	}
	fmt.Fprintln(os.Stderr, pe.paint(sDim, summary))
	return nil
}

func rel(base, p string) string {
	if r, err := filepath.Rel(base, p); err == nil && !strings.HasPrefix(r, "..") {
		return r
	}
	return p
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
