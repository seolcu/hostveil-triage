//go:build !linux

package triage

import "io/fs"

// statOf is a stub: collection runs only on Linux.
func statOf(info fs.FileInfo) (fileStat, bool) {
	return fileStat{size: info.Size(), mtime: info.ModTime().UTC(), ctime: info.ModTime().UTC()}, true
}
