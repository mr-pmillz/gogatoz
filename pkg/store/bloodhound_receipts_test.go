package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

// receiptTestStore opens and closes an isolated in-memory receipt database.
func receiptTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open receipt test store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// receiptTestDigest creates a lowercase SHA-256 of a synthetic body.
func receiptTestDigest(body string) string {
	digest := sha256.Sum256([]byte(body))
	return fmt.Sprintf("%x", digest)
}

// uploadReceiptFixture creates a receiver-bound accepted upload observation without real endpoint data.
func uploadReceiptFixture(stage string, body string) BloodHoundUploadReceipt {
	return BloodHoundUploadReceipt{
		Destination:         receiptTestDigest("instance"),
		ReceiverOperationID: "123e4567-e89b-42d3-a456-426614174000",
		NativeJobID:         42, Stage: stage, ZipBytes: int64(len(body)), ZipSHA256: receiptTestDigest(body), HTTPStatus: 200,
	}
}

func TestBloodHoundLegacyReceiptKeepsUnknownDestination(t *testing.T) {
	s := receiptTestStore(t)
	row := uploadReceiptFixture("started", "archive")
	// Older rows acquire a NULL destination column during AutoMigrate.
	if err := s.db.Omit("Destination").Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	got, err := s.GetBloodHoundUploadReceipt(t.Context(), row.ReceiverOperationID)
	if err != nil || got == nil || got.Destination != "" {
		t.Fatalf("unexpected migrated receipt: %+v, %v", got, err)
	}
	if err := s.AppendBloodHoundUploadReceipt(t.Context(), row); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("new endpoint claimed a legacy job: %v", err)
	}
}

// TestBloodHoundUploadReceiptAllowsOnlyProgressiveIdentity proves add-only phase and payload matching.
func TestBloodHoundUploadReceiptAllowsOnlyProgressiveIdentity(t *testing.T) {
	store := receiptTestStore(t)
	ctx := t.Context()
	receipt := uploadReceiptFixture("started", "PK synthetic")
	if err := store.AppendBloodHoundUploadReceipt(ctx, receipt); err != nil {
		t.Fatalf("record start: %v", err)
	}
	if err := store.AppendBloodHoundUploadReceipt(ctx, receipt); err != nil {
		t.Fatalf("repeat accepted observation is not idempotent: %v", err)
	}
	unknown, err := store.GetBloodHoundUploadReceipt(ctx, "missing")
	if err != nil || unknown != nil {
		t.Fatalf("missing receipt = %+v, err %v; want nil receipt", unknown, err)
	}
	stored, err := store.GetBloodHoundUploadReceipt(ctx, receipt.ReceiverOperationID)
	if err != nil || stored.Stage != "started" || stored.NativeJobID != 42 {
		t.Fatalf("accepted start = %+v, err %v", stored, err)
	}

	skipped := receipt
	skipped.Stage = "end-accepted"
	if err := store.AppendBloodHoundUploadReceipt(ctx, skipped); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("skipped file phase = %v, want conflict", err)
	}
	receipt.Stage = "file-accepted"
	receipt.HTTPStatus = 202
	if err := store.AppendBloodHoundUploadReceipt(ctx, receipt); err != nil {
		t.Fatalf("record file acceptance: %v", err)
	}
	receipt.Stage = "hijacked"
	if err := store.AppendBloodHoundUploadReceipt(ctx, receipt); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("unknown upload phase = %v, want conflict", err)
	}
	receipt.Stage = "end-accepted"
	receipt.HTTPStatus = 204
	if err := store.AppendBloodHoundUploadReceipt(ctx, receipt); err != nil {
		t.Fatalf("record accepted end: %v", err)
	}

	changed := receipt
	changed.ZipSHA256 = receiptTestDigest("different-payload")
	if err := store.AppendBloodHoundUploadReceipt(ctx, changed); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("substituted archive = %v, want conflict", err)
	}
	stored, err = store.GetBloodHoundUploadReceipt(ctx, receipt.ReceiverOperationID)
	if err != nil || stored.Stage != "end-accepted" || stored.ZipSHA256 != receiptTestDigest("PK synthetic") {
		t.Fatalf("stored native receipt = %+v, err %v", stored, err)
	}
}

// TestBloodHoundQueryReceiptsPreserveIndependentObservations checks native IDs and outcome classes.
func TestBloodHoundQueryReceiptsPreserveIndependentObservations(t *testing.T) {
	store := receiptTestStore(t)
	ctx := t.Context()
	previousID, createdID := int64(7), int64(9)
	candidate := BloodHoundQueryReceipt{
		Destination:         receiptTestDigest("instance"),
		ReceiverOperationID: "123e4567-e89b-42d3-a456-426614174000",
		QueryName:           "Synthetic query", QuerySHA256: receiptTestDigest("MATCH (n) RETURN n"),
		PreviousQueryID: &previousID, NewQueryID: &createdID, HTTPStatus: 201, Outcome: "created",
	}
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); err != nil {
		t.Fatalf("record query: %v", err)
	}
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); err != nil {
		t.Fatalf("identical native observation conflicted: %v", err)
	}
	loaded, err := store.GetBloodHoundQueryReceipt(ctx, candidate.ReceiverOperationID, candidate.QueryName)
	if err != nil || loaded.PreviousQueryID == nil || *loaded.PreviousQueryID != previousID || loaded.NewQueryID == nil || *loaded.NewQueryID != createdID {
		t.Fatalf("query receipt = %+v, err %v", loaded, err)
	}
	different := candidate
	different.QuerySHA256 = receiptTestDigest("MATCH (other) RETURN other")
	if err := store.AppendBloodHoundQueryReceipt(ctx, different); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("query body substitution = %v, want conflict", err)
	}
	otherNative := candidate
	otherNative.NewQueryID = &previousID
	if err := store.AppendBloodHoundQueryReceipt(ctx, otherNative); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("new native ID substitution = %v, want conflict", err)
	}
	uncertain := candidate
	uncertain.QueryName = "Uncertain query"
	uncertain.HTTPStatus = 503
	uncertain.Outcome = "uncertain"
	if err := store.AppendBloodHoundQueryReceipt(ctx, uncertain); err != nil {
		t.Fatalf("record uncertain query: %v", err)
	}
	loaded, err = store.GetBloodHoundQueryReceipt(ctx, uncertain.ReceiverOperationID, uncertain.QueryName)
	if err != nil || loaded.Outcome != "uncertain" || loaded.HTTPStatus != 503 {
		t.Fatalf("uncertain receipt = %+v, err %v", loaded, err)
	}
}

// TestBloodHoundQueryReceiptProgressionPreservesForwardMilestones checks add-only query phases.
func TestBloodHoundQueryReceiptProgressionPreservesForwardMilestones(t *testing.T) {
	store := receiptTestStore(t)
	ctx := t.Context()
	previousID, deleteStatus := int64(7), 204
	candidate := BloodHoundQueryReceipt{
		Destination:         receiptTestDigest("instance"),
		ReceiverOperationID: "123e4567-e89b-42d3-a456-426614174000",
		QueryName:           "forward-query", QuerySHA256: receiptTestDigest("MATCH forward"),
		PreviousQueryID: &previousID, HTTPStatus: 200, Outcome: "pending",
	}
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); err != nil {
		t.Fatalf("pending query: %v", err)
	}
	candidate.PreviousDeleteStatus = &deleteStatus
	candidate.Outcome = "deleted"
	candidate.HTTPStatus = deleteStatus
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); err != nil {
		t.Fatalf("accepted deletion: %v", err)
	}
	candidate.Outcome = "created"
	candidate.HTTPStatus = 201
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); err != nil {
		t.Fatalf("accepted creation: %v", err)
	}
	candidate.Outcome = "pending"
	if err := store.AppendBloodHoundQueryReceipt(ctx, candidate); !errors.Is(err, ErrBloodHoundReceiptConflict) {
		t.Fatalf("return to pending = %v, want conflict", err)
	}
	stored, err := store.GetBloodHoundQueryReceipt(ctx, candidate.ReceiverOperationID, candidate.QueryName)
	if err != nil || stored.Outcome != "created" || stored.PreviousDeleteStatus == nil || *stored.PreviousDeleteStatus != deleteStatus {
		t.Fatalf("forward receipt = %+v, err %v", stored, err)
	}
}

// TestBloodHoundReceiptReadFailureFailsClosed reproduces a checkpoint read failure without contacting a server.
func TestBloodHoundReceiptReadFailureFailsClosed(t *testing.T) {
	store := receiptTestStore(t)
	if err := store.DB().Exec("DROP TABLE blood_hound_upload_receipts").Error; err != nil {
		t.Fatalf("drop receipt table: %v", err)
	}
	if _, err := store.GetBloodHoundUploadReceipt(t.Context(), "123e4567-e89b-42d3-a456-426614174000"); err == nil {
		t.Fatal("receipt read failure was ignored")
	}
}
