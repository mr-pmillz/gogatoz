package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/mr-pmillz/gogatoz/pkg/store"
)

const maxGuardedUploadBytes = 256 << 20

// phasedUploader provides exact native staged-upload identity with no implicit retry.
type phasedUploader interface {
	DestinationID() string
	StartUpload(ctx context.Context, receiver, zipPath string) (*bloodhound.UploadReceipt, error)
	UploadFile(ctx context.Context, prior *bloodhound.UploadReceipt, zipPath string) (*bloodhound.UploadReceipt, error)
	EndUpload(ctx context.Context, prior *bloodhound.UploadReceipt) (*bloodhound.UploadReceipt, error)
}

// guardedUploadStore persists the same immutable identifiers and progressive phases as the phasing client.
type guardedUploadStore interface {
	GetBloodHoundUploadReceipt(ctx context.Context, receiver string) (*store.BloodHoundUploadReceipt, error)
	AppendBloodHoundUploadReceipt(ctx context.Context, receipt store.BloodHoundUploadReceipt) error
}

// guardedUploadOutcome is a bounded record containing no archive bytes, headers or response payloads.
type guardedUploadOutcome struct {
	Destination         string                  `json:"destination_sha256,omitempty"`
	SchemaVersion       string                  `json:"schema_version"`
	ReceiverOperationID string                  `json:"receiver_operation_id"`
	Mode                string                  `json:"mode"`
	NativeJobID         int64                   `json:"native_job_id,omitempty"`
	Stage               string                  `json:"stage"`
	ZipBytes            int64                   `json:"zip_bytes,omitempty"`
	ZipSHA256           string                  `json:"zip_sha256,omitempty"`
	HTTPStatus          int                     `json:"http_status,omitempty"`
	Outcome             string                  `json:"outcome"`
	UnverifiedStage     string                  `json:"unverified_stage,omitempty"`
	Error               *guardedSavedQueryError `json:"error,omitempty"`
}

// guardedUploadReceiptPath returns one receiver's dedicated staged-upload summary path.
func guardedUploadReceiptPath(dbPath, receiver string) string {
	return guardedReceiverReceiptPath(dbPath, "bloodhound-upload-receipt", receiver)
}

// legacyGuardedUploadReceiptPath returns the pre-receiver-specific upload summary path.
func legacyGuardedUploadReceiptPath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "bloodhound-upload-receipt.json")
}

// executeGuardedUpload resumes only the exact accepted native upload phase with the same frozen archive.
func executeGuardedUpload(ctx context.Context, client phasedUploader, receiver, zipPath string, receipts guardedUploadStore, dbPath string) (runErr error) {
	if ctx == nil || client == nil || receipts == nil || zipPath == "" || dbPath == "" || dbPath == ":memory:" || !validGuardedReceiver(receiver) {
		return fmt.Errorf("guarded BloodHound upload requires canonical receiver identity, frozen archive, and durable state")
	}
	frozen, err := readGuardedArchive(zipPath)
	if err != nil {
		return fmt.Errorf("freeze upload archive: %w", err)
	}
	receiptPath := guardedUploadReceiptPath(dbPath, receiver)
	guard, err := lockGuardedReceiver(ctx, dbPath, receiver, client.DestinationID())
	if err != nil {
		return err
	}
	defer guard.Close()
	summary := &guardedUploadOutcome{
		Destination:         guard.destination,
		SchemaVersion:       guardedQueryOutcomeVersion,
		ReceiverOperationID: receiver,
		Mode:                "bloodhound-upload",
		Stage:               "prepared",
		ZipBytes:            frozen.bytes,
		ZipSHA256:           frozen.sha256,
	}
	priorAttempt, err := readGuardedUploadAttempt(receiptPath, legacyGuardedUploadReceiptPath(dbPath), receiver)
	if err != nil {
		return err
	}
	current, err := loadAcceptedUpload(ctx, receipts, summary, frozen)
	if err != nil {
		return err
	}
	if err := applyGuardedUploadAttempt(priorAttempt, summary, current); err != nil {
		return err
	}
	if err := guard.bind(); err != nil {
		return err
	}
	defer func() {
		summary = buildGuardedUploadOutcome(summary, runErr)
		runErr = errors.Join(runErr, writeGuardedJSON(receiptPath, summary))
	}()
	for current.Stage != string(bloodhound.UploadStageEndAccepted) {
		attempt, failureStage, err := nextGuardedUploadAttempt(current.Stage)
		if err != nil {
			return err
		}
		summary.UnverifiedStage = attempt
		if err := writeGuardedUploadAttempt(receiptPath, summary, failureStage); err != nil {
			return err
		}
		switch current.Stage {
		case "":
			if err := cStartStep(ctx, client, receiver, zipPath, current, frozen, receipts, summary); err != nil {
				return err
			}
		case string(bloodhound.UploadStageStarted):
			if err := uploadStep(ctx, client, current, zipPath, frozen, receipts, summary); err != nil {
				return err
			}
		case string(bloodhound.UploadStageFileAccepted):
			if err := endStep(ctx, client, current, frozen, receipts, summary); err != nil {
				return err
			}
		}
		summary.UnverifiedStage = ""
		summary.Error = nil
		summary.Outcome = ""
		current.NativeJobID = summary.NativeJobID
		current.Stage = summary.Stage
		current.ZipBytes = summary.ZipBytes
		current.ZipSHA256 = summary.ZipSHA256
		current.HTTPStatus = summary.HTTPStatus
	}
	return nil
}

func loadAcceptedUpload(ctx context.Context, receipts guardedUploadStore, summary *guardedUploadOutcome, frozen frozenArchive) (*store.BloodHoundUploadReceipt, error) {
	current, err := receipts.GetBloodHoundUploadReceipt(ctx, summary.ReceiverOperationID)
	if err != nil {
		return nil, fmt.Errorf("read upload receipt: %w", err)
	}
	if current == nil {
		return &store.BloodHoundUploadReceipt{ReceiverOperationID: summary.ReceiverOperationID, Destination: summary.Destination}, nil
	}
	if current.Destination != summary.Destination {
		return nil, fmt.Errorf("upload receipt has a different or unknown BloodHound destination")
	}
	if err := immutableUploadArchive(*current, frozen); err != nil {
		return nil, err
	}
	summary.NativeJobID, summary.Stage, summary.HTTPStatus = current.NativeJobID, current.Stage, current.HTTPStatus
	return current, nil
}

// readGuardedUploadAttempt reads current receiver evidence and conservatively recovers same-receiver legacy uncertainty.
func readGuardedUploadAttempt(path, legacyPath, receiver string) (*guardedUploadOutcome, error) {
	contents, err := os.ReadFile(path)
	legacy := false
	if errors.Is(err, os.ErrNotExist) && legacyPath != "" {
		contents, err = os.ReadFile(legacyPath)
		legacy = true
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read unverified upload phase: %w", err)
	}
	var prior guardedUploadOutcome
	if err := json.Unmarshal(contents, &prior); err != nil {
		return nil, fmt.Errorf("decode unverified upload phase: %w", err)
	}
	if prior.ReceiverOperationID != receiver {
		if legacy && validGuardedReceiver(prior.ReceiverOperationID) {
			return nil, nil
		}
		return nil, fmt.Errorf("unverified upload phase receiver mismatch")
	}
	if prior.UnverifiedStage == "" {
		prior.UnverifiedStage = legacyGuardedUploadAttempt(&prior)
	}
	return &prior, nil
}

// legacyGuardedUploadAttempt recovers a conservative fence from receipts written before unverified_stage existed.
func legacyGuardedUploadAttempt(prior *guardedUploadOutcome) string {
	if prior.Outcome == "" || prior.Outcome == "complete" {
		return ""
	}
	if prior.Error != nil {
		switch prior.Error.Stage {
		case string(bloodhound.UploadStageStarted):
			return "start"
		case string(bloodhound.UploadStageFileAccepted):
			return "file"
		case string(bloodhound.UploadStageEndAccepted):
			return "end"
		}
	}
	if prior.Outcome != "uncertain" {
		return ""
	}
	switch prior.Stage {
	case "", "prepared":
		return "start"
	case string(bloodhound.UploadStageStarted):
		return "file"
	case string(bloodhound.UploadStageFileAccepted):
		return "end"
	default:
		return ""
	}
}

// applyGuardedUploadAttempt refuses replay unless native accepted progress proves that the local attempt has advanced.
func applyGuardedUploadAttempt(prior, summary *guardedUploadOutcome, current *store.BloodHoundUploadReceipt) error {
	if prior == nil {
		return nil
	}
	if prior.Destination != summary.Destination {
		return fmt.Errorf("upload checkpoint has a different or unknown BloodHound destination")
	}
	if prior.SchemaVersion != guardedQueryOutcomeVersion || prior.Mode != summary.Mode ||
		prior.ZipBytes != summary.ZipBytes || prior.ZipSHA256 != summary.ZipSHA256 {
		return fmt.Errorf("upload checkpoint does not match the frozen archive or operation")
	}
	accepted := guardedAcceptedUploadOrder(current.Stage)
	if prior.NativeJobID != 0 && prior.NativeJobID != current.NativeJobID || guardedAcceptedUploadOrder(prior.Stage) > accepted {
		return fmt.Errorf("upload checkpoint is inconsistent with the stored native job")
	}
	if prior.UnverifiedStage == "" {
		if prior.Outcome == "complete" && current.Stage != string(bloodhound.UploadStageEndAccepted) {
			return fmt.Errorf("completed upload has no matching accepted receipt")
		}
		return nil
	}
	target, failureStage, known := guardedUploadAttemptOrder(prior.UnverifiedStage)
	if !known || accepted < 0 {
		return &bloodhound.UploadError{Stage: bloodhound.UploadStage(current.Stage), Outcome: bloodhound.UploadOutcomeAmbiguous}
	}
	summary.UnverifiedStage = prior.UnverifiedStage
	if accepted >= target {
		summary.UnverifiedStage = ""
		return nil
	}
	kind := bloodhound.UploadOutcomeAmbiguous
	if prior.Error != nil && prior.Error.Kind == bloodhound.UploadOutcomeDefinite {
		kind = bloodhound.UploadOutcomeDefinite
	}
	return &bloodhound.UploadError{Stage: failureStage, Outcome: kind}
}

// guardedAcceptedUploadOrder maps only native accepted stages to a monotonic local sequence.
func guardedAcceptedUploadOrder(stage string) int {
	switch stage {
	case "":
		return 0
	case string(bloodhound.UploadStageStarted):
		return 1
	case string(bloodhound.UploadStageFileAccepted):
		return 2
	case string(bloodhound.UploadStageEndAccepted):
		return 3
	default:
		return -1
	}
}

// guardedUploadAttemptOrder validates a distinctly named unverified phase and reports its native failure stage.
func guardedUploadAttemptOrder(attempt string) (int, bloodhound.UploadStage, bool) {
	switch attempt {
	case "start":
		return 1, bloodhound.UploadStageStarted, true
	case "file":
		return 2, bloodhound.UploadStageFileAccepted, true
	case "end":
		return 3, bloodhound.UploadStageEndAccepted, true
	default:
		return 0, "", false
	}
}

// nextGuardedUploadAttempt derives the only legal mutation following the native accepted stage.
func nextGuardedUploadAttempt(stage string) (string, bloodhound.UploadStage, error) {
	accepted := guardedAcceptedUploadOrder(stage)
	for _, attempt := range []string{"start", "file", "end"} {
		target, failureStage, _ := guardedUploadAttemptOrder(attempt)
		if target == accepted+1 {
			return attempt, failureStage, nil
		}
	}
	return "", "", &bloodhound.UploadError{Stage: bloodhound.UploadStage(stage), Outcome: bloodhound.UploadOutcomeAmbiguous}
}

// writeGuardedUploadAttempt checkpoints an unverified local attempt before allowing its remote mutation.
func writeGuardedUploadAttempt(path string, summary *guardedUploadOutcome, failureStage bloodhound.UploadStage) error {
	checkpoint := *summary
	checkpoint.Outcome = "uncertain"
	checkpoint.Error = &guardedSavedQueryError{Stage: string(failureStage), Kind: bloodhound.UploadOutcomeAmbiguous}
	if err := writeGuardedJSON(path, &checkpoint); err != nil {
		return fmt.Errorf("persist unverified upload phase: %w", err)
	}
	return nil
}

// cStartStep performs one start then atomically records the accepted native job identity.
func cStartStep(ctx context.Context, client phasedUploader, receiver, zipPath string, current *store.BloodHoundUploadReceipt, frozen frozenArchive, receipts guardedUploadStore, summary *guardedUploadOutcome) error {
	receipt, err := client.StartUpload(ctx, receiver, zipPath)
	if err != nil {
		return err
	}
	return acceptUploadReceipt(ctx, receiver, current.NativeJobID, receipt, frozen, receipts, summary)
}

// uploadStep sends the same ZIP only when its frozen metadata has not changed, then records accepted file phase.
func uploadStep(ctx context.Context, client phasedUploader, current *store.BloodHoundUploadReceipt, zipPath string, frozen frozenArchive, receipts guardedUploadStore, summary *guardedUploadOutcome) error {
	if current.NativeJobID <= 0 || immutableUploadArchive(*current, frozen) != nil {
		return &bloodhound.UploadError{Stage: bloodhound.UploadStageFileAccepted, Outcome: bloodhound.UploadOutcomeDefinite}
	}
	prior := &bloodhound.UploadReceipt{Destination: current.Destination, ReceiverOperationID: current.ReceiverOperationID, NativeJobID: current.NativeJobID,
		Stage: bloodhound.UploadStage(current.Stage), ZipBytes: current.ZipBytes, ZipSHA256: current.ZipSHA256, HTTPStatus: current.HTTPStatus}
	receipt, err := client.UploadFile(ctx, prior, zipPath)
	if err != nil {
		return err
	}
	return acceptUploadReceipt(ctx, current.ReceiverOperationID, current.NativeJobID, receipt, frozen, receipts, summary)
}

// endStep completes only the original native job, never a newly-created substitute.
func endStep(ctx context.Context, client phasedUploader, current *store.BloodHoundUploadReceipt, frozen frozenArchive, receipts guardedUploadStore, summary *guardedUploadOutcome) error {
	if current.NativeJobID <= 0 || immutableUploadArchive(*current, frozen) != nil {
		return &bloodhound.UploadError{Stage: bloodhound.UploadStageEndAccepted, Outcome: bloodhound.UploadOutcomeDefinite}
	}
	prior := &bloodhound.UploadReceipt{Destination: current.Destination, ReceiverOperationID: current.ReceiverOperationID, NativeJobID: current.NativeJobID,
		Stage: bloodhound.UploadStage(current.Stage), ZipBytes: current.ZipBytes, ZipSHA256: current.ZipSHA256, HTTPStatus: current.HTTPStatus}
	receipt, err := client.EndUpload(ctx, prior)
	if err != nil {
		return err
	}
	return acceptUploadReceipt(ctx, current.ReceiverOperationID, current.NativeJobID, receipt, frozen, receipts, summary)
}

// acceptUploadReceipt persists accepted native state before advancing to the next mutation phase.
func acceptUploadReceipt(ctx context.Context, receiver string, nativeID int64, receipt *bloodhound.UploadReceipt, frozen frozenArchive, receipts guardedUploadStore, summary *guardedUploadOutcome) error {
	if receipt == nil || summary.Destination != receipt.Destination || receiver != receipt.ReceiverOperationID || (nativeID != 0 && nativeID != receipt.NativeJobID) || receipt.NativeJobID <= 0 {
		return &bloodhound.UploadError{Stage: bloodhoundUploadStage(receipt), Outcome: bloodhound.UploadOutcomeAmbiguous}
	}
	stage := string(receipt.Stage)
	if stage != string(bloodhound.UploadStageStarted) && stage != string(bloodhound.UploadStageFileAccepted) && stage != string(bloodhound.UploadStageEndAccepted) {
		return &bloodhound.UploadError{Stage: receipt.Stage, Outcome: bloodhound.UploadOutcomeAmbiguous}
	}
	if receipt.ZipBytes != frozen.bytes || receipt.ZipSHA256 != frozen.sha256 {
		return &bloodhound.UploadError{Stage: receipt.Stage, Outcome: bloodhound.UploadOutcomeDefinite}
	}
	r := store.BloodHoundUploadReceipt{Destination: receipt.Destination, ReceiverOperationID: receipt.ReceiverOperationID, NativeJobID: receipt.NativeJobID,
		Stage: string(receipt.Stage), ZipBytes: receipt.ZipBytes, ZipSHA256: receipt.ZipSHA256, HTTPStatus: receipt.HTTPStatus}
	switch receipt.Stage {
	case bloodhound.UploadStageStarted:
	case bloodhound.UploadStageFileAccepted:
	case bloodhound.UploadStageEndAccepted:
	default:
		return &bloodhound.UploadError{Stage: receipt.Stage, Outcome: bloodhound.UploadOutcomeAmbiguous}
	}
	if err := receipts.AppendBloodHoundUploadReceipt(ctx, r); err != nil {
		return fmt.Errorf("record accepted upload phase: %w", err)
	}
	summary.NativeJobID, summary.Stage, summary.ZipBytes, summary.ZipSHA256, summary.HTTPStatus = r.NativeJobID, r.Stage, r.ZipBytes, r.ZipSHA256, r.HTTPStatus
	return nil
}

// frozenArchive stores only size and SHA-256, not bytes discarded after metadata capture.
type frozenArchive struct {
	bytes  int64
	sha256 string
}

// readGuardedArchive applies the upload bound while reading, before any remote request is issued.
func readGuardedArchive(path string) (frozenArchive, error) {
	file, err := os.Open(path)
	if err != nil {
		return frozenArchive{}, err
	}
	defer file.Close()
	digest := sha256.New()
	written, err := io.Copy(digest, io.LimitReader(file, int64(maxGuardedUploadBytes)+1))
	if err != nil {
		return frozenArchive{}, err
	}
	if written > int64(maxGuardedUploadBytes) || written == 0 {
		return frozenArchive{}, &bloodhound.UploadError{Stage: bloodhound.UploadStageStarted, Outcome: bloodhound.UploadOutcomeDefinite}
	}
	return frozenArchive{bytes: written, sha256: fmt.Sprintf("%x", digest.Sum(nil))}, nil
}

// immutableUploadArchive refuses to resume a native job using any different ZIP metadata.
func immutableUploadArchive(current store.BloodHoundUploadReceipt, frozen frozenArchive) error {
	if current.NativeJobID <= 0 || current.ZipBytes != frozen.bytes || current.ZipSHA256 != frozen.sha256 {
		return &bloodhound.UploadError{Stage: bloodhound.UploadStage(current.Stage), Outcome: bloodhound.UploadOutcomeDefinite}
	}
	return nil
}

// buildGuardedUploadOutcome labels only complete, partial, rejected, or uncertain actual native outcomes.
func buildGuardedUploadOutcome(summary *guardedUploadOutcome, runErr error) *guardedUploadOutcome {
	if runErr == nil && summary.Stage == string(bloodhound.UploadStageEndAccepted) &&
		(summary.Mode == "bloodhound-schema" || summary.NativeJobID > 0) {
		summary.Outcome = "complete"
		return summary
	}
	stage, kind, status := "lifecycle", bloodhound.UploadOutcomeAmbiguous, 0
	var failure *bloodhound.UploadError
	var queryFailure *bloodhound.SavedQueryFailure
	switch {
	case errors.As(runErr, &failure):
		stage, kind = string(failure.Stage), failure.Outcome
	case errors.As(runErr, &queryFailure):
		stage, kind, status = queryFailure.Stage, queryFailure.Outcome, queryFailure.Status
	}
	summary.Error = &guardedSavedQueryError{Stage: stage, Kind: kind, Status: status}
	switch {
	case summary.Error.Kind == bloodhound.UploadOutcomeAmbiguous:
		summary.Outcome = "uncertain"
	case summary.NativeJobID > 0:
		summary.Outcome = "partial"
	default:
		summary.Outcome = "rejected"
	}
	return summary
}

// validGuardedReceiver checks canonical CASM UUID identity, never native bloodhound numeric IDs.
func validGuardedReceiver(receiver string) bool {
	parsed, err := uuid.Parse(receiver)
	return err == nil && parsed.String() == receiver
}

// bloodhoundUploadStage safely inspects a nil or typed native receipt for an error outcome.
func bloodhoundUploadStage(receipt *bloodhound.UploadReceipt) bloodhound.UploadStage {
	if receipt == nil {
		return ""
	}
	return receipt.Stage
}
