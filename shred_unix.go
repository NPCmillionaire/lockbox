//go:build !windows

package main

import (
	"io/fs"
	"path/filepath"
	"syscall"
)

func isMountPoint(abs string) bool {
	var st, pst syscall.Stat_t
	if syscall.Lstat(abs, &st) == nil && syscall.Stat(filepath.Dir(abs), &pst) == nil {
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Dev != pst.Dev {
			return true
		}
	}
	return false
}

func hasMultipleHardLinks(info fs.FileInfo) bool {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return true
	}
	return false
}
