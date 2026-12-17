//go:build !windows

package main

import (
	"os"
	"syscall"
)

// devID identifies the filesystem a path lives on, so a different stick
// mounted at the same path is noticed.
func devID(path string) uint64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Dev)
	}
	return 0
}
