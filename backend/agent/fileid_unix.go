//go:build !windows

package main

import (
	"os"
	"syscall"
)

// fileInode identifies a file independently of its name, which is how
// log rotation is noticed.
func fileInode(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Ino)
	}

	return 0
}
