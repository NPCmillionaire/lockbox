//go:build windows

package main

import (
	"io/fs"
	"path/filepath"
	"strings"
)

func isMountPoint(abs string) bool {
	vol := filepath.VolumeName(abs)
	if vol != "" && strings.EqualFold(filepath.Clean(abs), vol+string(filepath.Separator)) {
		return true
	}
	return false
}

func hasMultipleHardLinks(_ fs.FileInfo) bool {
	return false
}
