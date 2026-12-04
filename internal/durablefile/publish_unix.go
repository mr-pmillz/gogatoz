//go:build !windows

// Package durablefile publishes receipt files after their contents have been synced.
package durablefile

import (
	"errors"
	"os"
	"path/filepath"
)

func SyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func Publish(oldPath, newPath string) error {
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	return SyncDirectory(filepath.Dir(newPath))
}
