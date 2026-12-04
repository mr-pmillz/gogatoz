package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrBloodHoundReceiptConflict rejects a different native ID, payload or incompatible phase.
var ErrBloodHoundReceiptConflict = errors.New("bloodhound receipt conflicts with committed state")

// BloodHoundUploadReceipt records one definite accepted upload phase.
type BloodHoundUploadReceipt struct {
	Destination         string    `gorm:"column:destination_sha256;type:varchar(64)" json:"destination_sha256"`
	ReceiverOperationID string    `gorm:"type:text;primaryKey" json:"receiver_operation_id"`
	NativeJobID         int64     `gorm:"not null" json:"native_job_id"`
	Stage               string    `gorm:"not null" json:"stage"`
	ZipBytes            int64     `gorm:"not null" json:"zip_bytes"`
	ZipSHA256           string    `gorm:"type:varchar(64);not null" json:"zip_sha256"`
	HTTPStatus          int       `gorm:"not null" json:"http_status"`
	UpdatedAt           time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// BloodHoundQueryReceipt records one saved-query observation and its native numeric IDs.
type BloodHoundQueryReceipt struct {
	Destination          string    `gorm:"column:destination_sha256;type:varchar(64)" json:"destination_sha256"`
	ReceiverOperationID  string    `gorm:"type:text;primaryKey" json:"receiver_operation_id"`
	QueryName            string    `gorm:"type:text;primaryKey" json:"query_name"`
	QuerySHA256          string    `gorm:"type:varchar(64);not null" json:"query_sha256"`
	PreviousQueryID      *int64    `json:"previous_query_id,omitempty"`
	NewQueryID           *int64    `json:"new_query_id,omitempty"`
	HTTPStatus           int       `gorm:"not null" json:"http_status"`
	PreviousDeleteStatus *int      `json:"previous_delete_status,omitempty"`
	Outcome              string    `gorm:"not null" json:"outcome"`
	UpdatedAt            time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

var uploadStageOrder = map[string]int{"started": 1, "file-accepted": 2, "end-accepted": 3}

// GetBloodHoundUploadReceipt finds one exact receiver's accepted upload progress.
// A missing row is distinct from a storage failure, which must never be ignored before mutations.
func (s *Store) GetBloodHoundUploadReceipt(ctx context.Context, receiver string) (*BloodHoundUploadReceipt, error) {
	var receipt BloodHoundUploadReceipt
	err := s.db.WithContext(ctx).Where("receiver_operation_id = ?", receiver).Take(&receipt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &receipt, err
}

// AppendBloodHoundUploadReceipt records a definite accepted start, file, or end phase.
// Identical observations are idempotent. Conflicting evidence never gets replayed or substituted.
func (s *Store) AppendBloodHoundUploadReceipt(ctx context.Context, candidate BloodHoundUploadReceipt) error {
	if err := validateBloodHoundUploadReceipt(candidate); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		existing, err := loadBloodHoundUploadReceiptForUpdate(tx, candidate.ReceiverOperationID)
		if err != nil {
			return err
		}
		if existing == nil {
			if candidate.Stage != "started" {
				return ErrBloodHoundReceiptConflict
			}
			return tx.Create(&candidate).Error
		}
		if sameBloodHoundUploadReceipt(*existing, candidate) {
			return nil
		}
		if existing.Stage == candidate.Stage || !sameUploadZip(*existing, candidate) || uploadStageOrder[candidate.Stage] != uploadStageOrder[existing.Stage]+1 {
			return ErrBloodHoundReceiptConflict
		}
		existing.Stage, existing.HTTPStatus = candidate.Stage, candidate.HTTPStatus
		existing.UpdatedAt = time.Now().UTC()
		return tx.Save(existing).Error
	})
}

// loadBloodHoundUploadReceiptForUpdate serializes observations for one receiver without inventing native state.
func loadBloodHoundUploadReceiptForUpdate(tx *gorm.DB, receiver string) (*BloodHoundUploadReceipt, error) {
	var receipt BloodHoundUploadReceipt
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("receiver_operation_id = ?", receiver).Take(&receipt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &receipt, err
}

// sameBloodHoundUploadReceipt accepts an idempotent repeated observation, not a replayed mutation.
func sameBloodHoundUploadReceipt(existing, candidate BloodHoundUploadReceipt) bool {
	return sameUploadZip(existing, candidate) && existing.Stage == candidate.Stage && existing.HTTPStatus == candidate.HTTPStatus
}

// sameUploadZip requires the same receiver, native job ID and frozen archive metadata.
func sameUploadZip(existing, candidate BloodHoundUploadReceipt) bool {
	return existing.Destination == candidate.Destination && existing.ReceiverOperationID == candidate.ReceiverOperationID && existing.NativeJobID == candidate.NativeJobID && existing.ZipBytes == candidate.ZipBytes && existing.ZipSHA256 == candidate.ZipSHA256
}

// validateBloodHoundUploadReceipt enforces positive job identity and the documented protocol bounds.
func validateBloodHoundUploadReceipt(receipt BloodHoundUploadReceipt) error {
	if !validSHA256Hex(receipt.Destination) {
		return fmt.Errorf("%w: upload receipt requires a destination", ErrBloodHoundReceiptConflict)
	}
	if !receiverOperationIDIsCanonical(receipt.ReceiverOperationID) || receipt.NativeJobID <= 0 || uploadStageOrder[receipt.Stage] == 0 || !validSHA256Hex(receipt.ZipSHA256) || receipt.ZipBytes < 0 || receipt.ZipBytes > 256<<20 || !uploadHTTPAccepted(receipt.Stage, receipt.HTTPStatus) {
		return fmt.Errorf("%w: invalid upload receipt", ErrBloodHoundReceiptConflict)
	}
	return nil
}

// uploadHTTPAccepted recognizes only the statuses documented for each planned phase.
func uploadHTTPAccepted(stage string, status int) bool {
	if status < 200 || status > 299 || status == 202 && stage != "file-accepted" {
		return false
	}
	return uploadStageOrder[stage] != 0
}

// GetBloodHoundQueryReceipt finds one query by receiver and exact case-sensitive name.
func (s *Store) GetBloodHoundQueryReceipt(ctx context.Context, receiver, queryName string) (*BloodHoundQueryReceipt, error) {
	var receipt BloodHoundQueryReceipt
	err := s.db.WithContext(ctx).Where("receiver_operation_id = ? AND query_name = ?", receiver, queryName).Take(&receipt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &receipt, err
}

// AppendBloodHoundQueryReceipt records a query outcome without changing old IDs or body identity.
func (s *Store) AppendBloodHoundQueryReceipt(ctx context.Context, candidate BloodHoundQueryReceipt) error {
	if err := validateBloodHoundQueryReceipt(candidate); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current BloodHoundQueryReceipt
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("receiver_operation_id = ? AND query_name = ?", candidate.ReceiverOperationID, candidate.QueryName).Take(&current).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			return tx.Create(&candidate).Error
		case err != nil:
			return err
		case current.Destination != candidate.Destination:
			return ErrBloodHoundReceiptConflict
		case current.ReceiverOperationID == candidate.ReceiverOperationID && current.QueryName == candidate.QueryName &&
			current.QuerySHA256 == candidate.QuerySHA256 && sameOptionalNativeID(current.PreviousQueryID, candidate.PreviousQueryID) &&
			sameOptionalNativeID(current.NewQueryID, candidate.NewQueryID) && sameOptionalInt(current.PreviousDeleteStatus, candidate.PreviousDeleteStatus) &&
			current.HTTPStatus == candidate.HTTPStatus && current.Outcome == candidate.Outcome:
			return nil
		case canAdvanceQueryOutcome(current, candidate):
			current.Outcome, current.HTTPStatus = candidate.Outcome, candidate.HTTPStatus
			current.PreviousQueryID, current.NewQueryID, current.PreviousDeleteStatus = candidate.PreviousQueryID, candidate.NewQueryID, candidate.PreviousDeleteStatus
			current.UpdatedAt = time.Now().UTC()
			return tx.Save(&current).Error
		default:
			return ErrBloodHoundReceiptConflict
		}
	})
}

// validateBloodHoundQueryReceipt enforces bounded names, body digests and native outcome classes.
func validateBloodHoundQueryReceipt(receipt BloodHoundQueryReceipt) error {
	if !validSHA256Hex(receipt.Destination) {
		return fmt.Errorf("%w: query receipt requires a destination", ErrBloodHoundReceiptConflict)
	}
	if !receiverOperationIDIsCanonical(receipt.ReceiverOperationID) || receipt.QueryName == "" || len(receipt.QueryName) > 512 || !validSHA256Hex(receipt.QuerySHA256) || receipt.HTTPStatus < 100 || receipt.HTTPStatus > 599 {
		return fmt.Errorf("%w: invalid query receipt", ErrBloodHoundReceiptConflict)
	}
	if !positiveOptionalID(receipt.PreviousQueryID) || !positiveOptionalID(receipt.NewQueryID) {
		return fmt.Errorf("%w: invalid native query ID", ErrBloodHoundReceiptConflict)
	}
	switch receipt.Outcome {
	case "pending", "deleted", "created", "rejected", "uncertain":
		if receipt.Outcome == "deleted" && (receipt.PreviousQueryID == nil || receipt.PreviousDeleteStatus == nil) {
			return fmt.Errorf("%w: deletion requires previous identity and accepted outcome", ErrBloodHoundReceiptConflict)
		}
		return nil
	default:
		return fmt.Errorf("%w: invalid query outcome", ErrBloodHoundReceiptConflict)
	}
}

// canAdvanceQueryOutcome permits only ordered progression with identical receiver and query identity.
func canAdvanceQueryOutcome(current, candidate BloodHoundQueryReceipt) bool {
	if current.ReceiverOperationID != candidate.ReceiverOperationID || current.QueryName != candidate.QueryName || current.QuerySHA256 != candidate.QuerySHA256 {
		return false
	}
	if current.NewQueryID != nil && (candidate.NewQueryID == nil || *current.NewQueryID != *candidate.NewQueryID) {
		return false
	}
	if current.PreviousQueryID != nil && (candidate.PreviousQueryID == nil || *current.PreviousQueryID != *candidate.PreviousQueryID) {
		return false
	}
	if current.PreviousDeleteStatus != nil && (candidate.PreviousDeleteStatus == nil || *current.PreviousDeleteStatus != *candidate.PreviousDeleteStatus) {
		return false
	}
	if candidate.Outcome == "created" && current.PreviousQueryID != nil && current.PreviousDeleteStatus == nil {
		return false
	}
	return queryOutcomeOrder(candidate.Outcome) > queryOutcomeOrder(current.Outcome)
}

// queryOutcomeOrder preserves accepted mutations while forbidding returns to uncertain earlier work.
func queryOutcomeOrder(outcome string) int {
	switch outcome {
	case "pending":
		return 0
	case "deleted":
		return 1
	case "created":
		return 2
	case "rejected", "uncertain":
		return 3
	default:
		return -1
	}
}

// sameOptionalInt compares nullable native HTTP delete outcomes.
func sameOptionalInt(left, right *int) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

// positiveOptionalID supports servers that omit numeric query IDs but forbids explicit invalid IDs.
func positiveOptionalID(value *int64) bool { return value == nil || *value > 0 }

// sameOptionalNativeID compares nullable native IDs without coercion.
func sameOptionalNativeID(left, right *int64) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

// validSHA256Hex checks a lowercase hexadecimal SHA-256 digest.
func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// receiverOperationIDIsCanonical accepts exactly the validated canonical UUID form.
func receiverOperationIDIsCanonical(receiver string) bool {
	parsed, err := uuid.Parse(receiver)
	return err == nil && receiver == parsed.String()
}
