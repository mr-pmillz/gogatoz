//go:build unix

package cmd

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func openPrivateCredential(path string) (*os.File, error) {
	// O_NONBLOCK lets us reject a FIFO without waiting for a writer.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path) //nolint:gosec // successful open returns a nonnegative descriptor
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || (info.Mode().Perm() != 0o400 && info.Mode().Perm() != 0o600)) {
		err = errors.New("credential must be a regular 0400 or 0600 file")
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
