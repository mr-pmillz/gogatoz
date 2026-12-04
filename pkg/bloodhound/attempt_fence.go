package bloodhound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// mutationAttemptVersion identifies the bounded, additive attempt-fence representation.
	mutationAttemptVersion = "gogatoz.bloodhound.attempts.v1"
	// mutationOperationSchema is the canonical schema-upload operation name.
	mutationOperationSchema = "bloodhound-schema"
	// mutationOperationSavedQuery is the canonical saved-query workflow name.
	mutationOperationSavedQuery = "bloodhound-queries"
	// mutationAttemptStarted means an exclusive phase was fenced before its first HTTP request.
	mutationAttemptStarted = "attempted"
	// mutationAttemptAccepted means the exact fenced phase was accepted by BloodHound.
	mutationAttemptAccepted = "accepted"
	// mutationAttemptRejected means BloodHound definitely rejected the exact fenced phase.
	mutationAttemptRejected = "rejected"
	// mutationAttemptUncertain means the exact fenced phase cannot safely be attempted again.
	mutationAttemptUncertain = "uncertain"

	maxMutationAttemptBytes = 64 << 10
)

// ErrMutationAttemptExists reports that an exact receiver operation phase already has durable evidence.
var ErrMutationAttemptExists = errors.New("bloodhound mutation attempt already fenced")

// MutationAttempt is bounded lifecycle evidence containing identities and digests, never credentials or request bodies.
type MutationAttempt struct {
	SchemaVersion       string `json:"schema_version"`
	ReceiverOperationID string `json:"receiver_operation_id"`
	Operation           string `json:"operation"`
	QueryName           string `json:"query_name,omitempty"`
	Phase               string `json:"phase"`
	BodySHA256          string `json:"body_sha256"`
	NativeQueryID       *int64 `json:"native_query_id,omitempty"`
	HTTPStatus          int    `json:"http_status,omitempty"`
	Outcome             string `json:"outcome"`
	Source              string `json:"source,omitempty"`
}

// AttemptFenceStore durably reserves exclusive mutation phases and records their terminal evidence.
type AttemptFenceStore interface {
	ReserveMutationAttempt(ctx context.Context, attempt MutationAttempt) (*MutationAttempt, error)
	CompleteMutationAttempt(ctx context.Context, attempt MutationAttempt) error
}

// FileAttemptFenceStore stores receiver-specific attempt fences below one durable local root.
type FileAttemptFenceStore struct {
	root string
}

// NewFileAttemptFenceStore creates a local fence store rooted at a caller-selected durable directory.
func NewFileAttemptFenceStore(root string) (*FileAttemptFenceStore, error) {
	if strings.TrimSpace(root) == "" || root == ":memory:" {
		return nil, errors.New("bloodhound attempt fence root is required")
	}
	return &FileAttemptFenceStore{root: root}, nil
}

// ReserveMutationAttempt atomically creates an attempted fence or returns its already-existing evidence.
func (s *FileAttemptFenceStore) ReserveMutationAttempt(ctx context.Context, attempt MutationAttempt) (*MutationAttempt, error) {
	if ctx == nil {
		return nil, errors.New("bloodhound mutation attempt context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	attempt.Outcome = mutationAttemptStarted
	attempt.HTTPStatus = 0
	attempt.NativeQueryID = nil
	attempt.Source = ""
	if err := validateMutationAttempt(attempt, true); err != nil {
		return nil, err
	}
	path, err := s.mutationAttemptPath(attempt)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create bloodhound attempt fence directory: %w", err)
	}
	encoded, err := json.Marshal(attempt)
	if err != nil {
		return nil, fmt.Errorf("encode bloodhound attempt fence: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // canonical receiver and fixed operation names define this path
	if errors.Is(err, os.ErrExist) {
		prior, readErr := readMutationAttempt(path)
		if readErr != nil {
			return nil, readErr
		}
		return &prior, ErrMutationAttemptExists
	}
	if err != nil {
		return nil, fmt.Errorf("reserve bloodhound mutation attempt: %w", err)
	}
	if err := writeAndCloseAttempt(file, encoded); err != nil {
		return nil, err
	}
	if err := syncMutationAttemptDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return nil, nil
}

// CompleteMutationAttempt atomically advances only the exact previously attempted identity to terminal evidence.
func (s *FileAttemptFenceStore) CompleteMutationAttempt(ctx context.Context, attempt MutationAttempt) error {
	if ctx == nil {
		return errors.New("bloodhound mutation completion context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateMutationAttempt(attempt, false); err != nil {
		return err
	}
	path, err := s.mutationAttemptPath(attempt)
	if err != nil {
		return err
	}
	current, err := readMutationAttempt(path)
	if err != nil {
		return err
	}
	if sameMutationAttempt(current, attempt) {
		return nil
	}
	if current.Outcome != mutationAttemptStarted || !sameMutationAttemptIdentity(current, attempt) {
		return ErrMutationAttemptExists
	}
	encoded, err := json.Marshal(attempt)
	if err != nil {
		return fmt.Errorf("encode completed bloodhound attempt fence: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".bloodhound-attempt-*")
	if err != nil {
		return fmt.Errorf("create completed bloodhound attempt fence: %w", err)
	}
	name := temporary.Name()
	defer os.Remove(name) //nolint:errcheck // best-effort cleanup after success or failure
	if err := writeAndCloseAttempt(temporary, encoded); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("publish completed bloodhound attempt fence: %w", err)
	}
	return syncMutationAttemptDirectory(filepath.Dir(path))
}

// mutationAttemptPath derives a collision-free receiver, query-name and phase path from validated identities.
func (s *FileAttemptFenceStore) mutationAttemptPath(attempt MutationAttempt) (string, error) {
	if s == nil || strings.TrimSpace(s.root) == "" {
		return "", errors.New("bloodhound attempt fence store is unavailable")
	}
	parts := []string{s.root, "bloodhound-attempts", attempt.ReceiverOperationID, attempt.Operation}
	if attempt.Operation == mutationOperationSavedQuery {
		digest := sha256.Sum256([]byte(attempt.QueryName))
		parts = append(parts, hex.EncodeToString(digest[:]))
	}
	parts = append(parts, attempt.Phase+".json")
	return filepath.Join(parts...), nil
}

// validateMutationAttempt enforces canonical identities and the exclusive-versus-terminal outcome split.
func validateMutationAttempt(attempt MutationAttempt, reserve bool) error {
	if attempt.SchemaVersion != mutationAttemptVersion || !validReceiverOperationID(attempt.ReceiverOperationID) || attempt.ReceiverOperationID == "" || !validMutationDigest(attempt.BodySHA256) {
		return errors.New("invalid bloodhound mutation attempt identity")
	}
	switch attempt.Operation {
	case mutationOperationSchema:
		if attempt.QueryName != "" || attempt.Phase != "schema" {
			return errors.New("invalid bloodhound schema attempt phase")
		}
	case mutationOperationSavedQuery:
		if attempt.QueryName == "" || len(attempt.QueryName) > 512 || attempt.Phase != "create" && attempt.Phase != "delete" {
			return errors.New("invalid bloodhound saved-query attempt phase")
		}
	default:
		return errors.New("invalid bloodhound mutation operation")
	}
	if reserve {
		if attempt.Outcome != mutationAttemptStarted || attempt.HTTPStatus != 0 || attempt.NativeQueryID != nil || attempt.Source != "" {
			return errors.New("invalid bloodhound mutation reservation")
		}
		return nil
	}
	if attempt.Outcome != mutationAttemptAccepted && attempt.Outcome != mutationAttemptRejected && attempt.Outcome != mutationAttemptUncertain {
		return errors.New("invalid bloodhound mutation completion")
	}
	if attempt.HTTPStatus < 0 || attempt.HTTPStatus > 599 || attempt.NativeQueryID != nil && *attempt.NativeQueryID <= 0 {
		return errors.New("invalid bloodhound mutation completion evidence")
	}
	return nil
}

// validMutationDigest checks one lowercase SHA-256 hexadecimal body identity.
func validMutationDigest(digest string) bool {
	if len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// readMutationAttempt reads one bounded regular JSON file and refuses ambiguous legacy shapes.
func readMutationAttempt(path string) (MutationAttempt, error) {
	var attempt MutationAttempt
	info, err := os.Lstat(path)
	if err != nil {
		return attempt, fmt.Errorf("inspect bloodhound mutation attempt: %w", err)
	}
	if !info.Mode().IsRegular() {
		return attempt, errors.New("bloodhound mutation attempt is not a regular file")
	}
	file, err := os.Open(path) //nolint:gosec // path was validated as an existing regular fence file
	if err != nil {
		return attempt, fmt.Errorf("open bloodhound mutation attempt: %w", err)
	}
	decoder := json.NewDecoder(io.LimitReader(file, maxMutationAttemptBytes+1))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&attempt)
	closeErr := file.Close()
	if decodeErr != nil {
		return attempt, fmt.Errorf("decode bloodhound mutation attempt: %w", decodeErr)
	}
	if closeErr != nil {
		return attempt, fmt.Errorf("close bloodhound mutation attempt: %w", closeErr)
	}
	if err := validateMutationAttempt(attempt, attempt.Outcome == mutationAttemptStarted); err != nil {
		return attempt, err
	}
	return attempt, nil
}

// sameMutationAttemptIdentity compares all immutable fields used to fence an external phase.
func sameMutationAttemptIdentity(left MutationAttempt, right MutationAttempt) bool {
	return left.SchemaVersion == right.SchemaVersion && left.ReceiverOperationID == right.ReceiverOperationID &&
		left.Operation == right.Operation && left.QueryName == right.QueryName && left.Phase == right.Phase &&
		left.BodySHA256 == right.BodySHA256
}

// sameMutationAttempt compares immutable identity and terminal evidence for idempotent completion.
func sameMutationAttempt(left MutationAttempt, right MutationAttempt) bool {
	return sameMutationAttemptIdentity(left, right) && left.Outcome == right.Outcome && left.HTTPStatus == right.HTTPStatus &&
		sameMutationQueryID(left.NativeQueryID, right.NativeQueryID) && left.Source == right.Source
}

// sameMutationQueryID compares nullable native IDs without coercion.
func sameMutationQueryID(left, right *int64) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

// writeAndCloseAttempt durably writes one complete private fence document.
func writeAndCloseAttempt(file *os.File, encoded []byte) error {
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure bloodhound attempt fence: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return fmt.Errorf("write bloodhound attempt fence: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync bloodhound attempt fence: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close bloodhound attempt fence: %w", err)
	}
	return nil
}

// syncMutationAttemptDirectory makes a fence creation or rename durable across restart.
func syncMutationAttemptDirectory(path string) error {
	directory, err := os.Open(path) //nolint:gosec // caller provides a validated local fence directory
	if err != nil {
		return fmt.Errorf("open bloodhound attempt fence directory: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return fmt.Errorf("sync bloodhound attempt fence directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close bloodhound attempt fence directory: %w", closeErr)
	}
	return nil
}
