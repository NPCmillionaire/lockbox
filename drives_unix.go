//go:build !windows

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// listDrives returns mounted external volumes: /Volumes/* on macOS and
// /media, /run/media and /mnt mounts on Linux.
func listDrives() []driveInfo {
	var out []driveInfo
	add := func(p string) {
		if !isMountPoint(p) {
			return
		}
		free, total := diskSpace(p)
		out = append(out, driveInfo{path: p, name: filepath.Base(p), free: free, total: total})
	}
	if runtime.GOOS == "darwin" {
		ents, _ := os.ReadDir("/Volumes")
		for _, e := range ents {
			if e.Type()&os.ModeSymlink != 0 || strings.HasPrefix(e.Name(), ".") || strings.HasPrefix(e.Name(), "com.apple.") {
				continue // the boot volume shows up as a symlink to /
			}
			add(filepath.Join("/Volumes", e.Name()))
		}
		return out
	}
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		mp := unescapeMount(fields[1])
		if strings.HasPrefix(mp, "/media/") || strings.HasPrefix(mp, "/run/media/") || strings.HasPrefix(mp, "/mnt/") {
			add(mp)
		}
	}
	return out
}

// unescapeMount decodes \040-style octal escapes in /proc/mounts paths.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func diskSpace(p string) (free, total uint64) {
	var st unix.Statfs_t
	if unix.Statfs(p, &st) != nil {
		return 0, 0
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}

func isSystemDrive(p string) bool { return filepath.Clean(p) == "/" }
