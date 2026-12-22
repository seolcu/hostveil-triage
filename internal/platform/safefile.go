package platform

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// ReadFileNoFollow reads a regular file of at most limit bytes. It refuses a
// symlink in the last path component and anything that is not a regular file.
//
// O_NONBLOCK keeps open from blocking on a FIFO, and the type is checked on
// the open descriptor, so the file cannot be swapped in between.
func ReadFileNoFollow(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the guarded open
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file (%v)", path, fi.Mode().Type())
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, nil
}
