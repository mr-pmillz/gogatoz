package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mr-pmillz/gogatoz/internal/durablefile"
	"github.com/rogpeppe/go-internal/lockedfile"
)

// All commands for a receiver share this persistent file, which is never renamed.
// The OS releases its exclusive lock on exit. Checkpoints survive process failure.
type guardedReceiver struct {
	*lockedfile.File
	destination string
	bound       bool
}

func lockGuardedReceiver(ctx context.Context, dbPath, receiver, destination string) (*guardedReceiver, error) {
	if len(destination) != 64 {
		return nil, errors.New("guarded BloodHound operation requires a valid destination URL")
	}
	path := filepath.Join(filepath.Dir(dbPath), "bloodhound-receiver-"+receiver+".lock")
	file, err := lockedfile.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock BloodHound receiver: %w", err)
	}
	contents, err := io.ReadAll(io.LimitReader(file, 65))
	if err == nil && len(contents) != 0 && string(contents) != destination {
		err = errors.New("BloodHound receiver belongs to a different destination")
	}
	if err = errors.Join(err, ctx.Err()); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &guardedReceiver{File: file, destination: destination, bound: len(contents) != 0}, nil
}

// bind publishes a newly admitted destination before its first request.
func (r *guardedReceiver) bind() error {
	if r.bound {
		return nil
	}
	if _, err := r.WriteString(r.destination); err != nil {
		return err
	}
	if err := r.Sync(); err != nil {
		return err
	}
	return durablefile.SyncDirectory(filepath.Dir(r.Name()))
}
