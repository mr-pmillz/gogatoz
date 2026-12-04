package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mr-pmillz/gogatoz/internal/durablefile"
	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/mr-pmillz/gogatoz/pkg/store"
)

const guardedQueryOutcomeVersion = "gogatoz.bloodhound.receipts.v1"

// guardedSavedQueryInstaller provides the receiver-aware saved query behavior without generic retries.
type guardedSavedQueryInstaller interface {
	DestinationID() string
	InstallSavedQuery(ctx context.Context, receiver string, receipts bloodhound.SavedQueryReceiptStore, query bloodhound.SavedQuery) (*store.BloodHoundQueryReceipt, error)
}

// guardedSavedQueryOutcome is a bounded, non-secret operation receipt summary.
type guardedSavedQueryOutcome struct {
	Destination         string                         `json:"destination_sha256,omitempty"`
	SchemaVersion       string                         `json:"schema_version"`
	ReceiverOperationID string                         `json:"receiver_operation_id"`
	Outcome             string                         `json:"outcome"`
	Accepted            int                            `json:"accepted"`
	Expected            int                            `json:"expected"`
	Records             []store.BloodHoundQueryReceipt `json:"records"`
	Error               *guardedSavedQueryError        `json:"error,omitempty"`
}

// guardedSavedQueryError is a bounded state classification without request or response bodies.
type guardedSavedQueryError struct {
	Stage  string                   `json:"stage"`
	Kind   bloodhound.UploadOutcome `json:"kind"`
	Status int                      `json:"status,omitempty"`
}

// guardedQueryReceiptPath returns one receiver's dedicated saved-query summary path.
func guardedQueryReceiptPath(dbPath, receiver string) string {
	return guardedReceiverReceiptPath(dbPath, "bloodhound-queries-receipts", receiver)
}

// legacyGuardedQueryReceiptPath returns the pre-receiver-specific saved-query summary path.
func legacyGuardedQueryReceiptPath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "bloodhound-queries-receipts.json")
}

// executeGuardedQueries installs each named saved query at most once and records every definite and ambiguous result.
func executeGuardedQueries(ctx context.Context, client guardedSavedQueryInstaller, queries []bloodhound.SavedQuery, receiver string, receipts *store.Store, dbPath string) (runErr error) {
	if ctx == nil || client == nil || receipts == nil || !validGuardedReceiver(receiver) || dbPath == "" || dbPath == ":memory:" {
		return fmt.Errorf("guarded BloodHound queries require canonical receiver identity and durable receipt storage")
	}
	if duplicateSavedQueryNames(queries) {
		return fmt.Errorf("guarded BloodHound queries reject duplicate exact names before native mutation")
	}
	guard, err := lockGuardedReceiver(ctx, dbPath, receiver, client.DestinationID())
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := validateGuardedQueryEvidence(ctx, dbPath, receiver, guard.destination, receipts); err != nil {
		return err
	}
	if native, ok := client.(*bloodhound.Client); ok {
		client, err = guardedAttemptClient(native, dbPath)
		if err != nil {
			return err
		}
	}
	if err := guard.bind(); err != nil {
		return err
	}
	summary := &guardedSavedQueryOutcome{Destination: guard.destination, SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: receiver, Expected: len(queries)}
	defer func() {
		runErr = errors.Join(runErr, writeGuardedQueryOutcome(guardedQueryReceiptPath(dbPath, receiver), buildGuardedQueryOutcome(summary, runErr)))
	}()
	for _, query := range queries {
		receipt, err := client.InstallSavedQuery(ctx, receiver, receipts, query)
		if receipt != nil {
			summary.Records = append(summary.Records, *receipt)
			if receipt.Outcome == "created" {
				summary.Accepted++
			}
		}
		if err != nil {
			return fmt.Errorf("saved query installation stopped after %d accepted observations: %w", summary.Accepted, err)
		}
	}
	return nil
}

func validateGuardedQueryEvidence(ctx context.Context, dbPath, receiver, destination string, receipts *store.Store) error {
	legacy, err := readGuardedQueryOutcome(legacyGuardedQueryReceiptPath(dbPath), receiver, true)
	if err != nil {
		return err
	}
	if legacy != nil {
		if legacy.Destination != destination {
			return fmt.Errorf("saved-query receipt has a different or unknown BloodHound destination")
		}
		if legacy.Outcome != "complete" {
			return legacyGuardedQueryFailure(legacy)
		}
	}
	current, err := readGuardedQueryOutcome(guardedQueryReceiptPath(dbPath, receiver), receiver, false)
	if err != nil || current == nil {
		return err
	}
	if current.Destination != destination {
		return fmt.Errorf("saved-query summary has a different or unknown BloodHound destination")
	}
	for _, record := range current.Records {
		stored, err := receipts.GetBloodHoundQueryReceipt(ctx, receiver, record.QueryName)
		if err != nil {
			return err
		}
		if stored == nil || stored.Destination != destination || stored.QuerySHA256 != record.QuerySHA256 {
			return fmt.Errorf("saved-query summary has no matching database receipt")
		}
	}
	return nil
}

// duplicateSavedQueryNames rejects repeated exact case-sensitive names before any client-side operation.
func duplicateSavedQueryNames(queries []bloodhound.SavedQuery) bool {
	names := make(map[string]struct{}, len(queries))
	for _, query := range queries {
		if _, exists := names[query.Name]; exists {
			return true
		}
		names[query.Name] = struct{}{}
	}
	return false
}

// The pre-receiver-specific summary path may legitimately belong to a different receiver.
func readGuardedQueryOutcome(path, receiver string, allowForeign bool) (*guardedSavedQueryOutcome, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read saved-query receipt: %w", err)
	}
	var outcome guardedSavedQueryOutcome
	if err := json.Unmarshal(contents, &outcome); err != nil {
		return nil, fmt.Errorf("decode saved-query receipt: %w", err)
	}
	if outcome.ReceiverOperationID != receiver {
		if allowForeign && validGuardedReceiver(outcome.ReceiverOperationID) {
			return nil, nil
		}
		return nil, fmt.Errorf("saved-query receipt receiver mismatch")
	}
	if outcome.SchemaVersion != guardedQueryOutcomeVersion {
		return nil, fmt.Errorf("saved-query receipt version mismatch")
	}
	return &outcome, nil
}

// legacyGuardedQueryFailure conserves terminal historical evidence without guessing at an unfenced next query.
func legacyGuardedQueryFailure(outcome *guardedSavedQueryOutcome) error {
	stage, kind, status := "resume", bloodhound.UploadOutcomeAmbiguous, 0
	if outcome.Error != nil {
		if outcome.Error.Stage != "" {
			stage = outcome.Error.Stage
		}
		if outcome.Error.Kind == bloodhound.UploadOutcomeDefinite && outcome.Outcome != "uncertain" {
			kind = bloodhound.UploadOutcomeDefinite
		}
		status = outcome.Error.Status
	}
	return &bloodhound.SavedQueryFailure{Stage: stage, Outcome: kind, Status: status}
}

// buildGuardedQueryOutcome classifies complete, partial, definite-rejection and uncertain observed work.
func buildGuardedQueryOutcome(outcome *guardedSavedQueryOutcome, runErr error) *guardedSavedQueryOutcome {
	if runErr == nil && outcome.Accepted == outcome.Expected {
		outcome.Outcome = "complete"
		return outcome
	}
	failure := failureFromGuardedQuery(runErr)
	outcome.Error = failure
	switch {
	case failure.Kind == bloodhound.UploadOutcomeAmbiguous:
		outcome.Outcome = "uncertain"
	case outcomeAcceptedDelete(outcome.Records) || outcome.Accepted > 0:
		outcome.Outcome = "partial"
	default:
		outcome.Outcome = "rejected"
	}
	return outcome
}

// outcomeAcceptedDelete reports whether any receipt proves an earlier query was deleted or already absent.
func outcomeAcceptedDelete(records []store.BloodHoundQueryReceipt) bool {
	for _, record := range records {
		status := record.PreviousDeleteStatus
		if status != nil && (*status >= http.StatusOK && *status < http.StatusMultipleChoices || *status == http.StatusNotFound) {
			return true
		}
	}
	return false
}

// failureFromGuardedQuery preserves only a bounded protocol phase, certainty and status.
func failureFromGuardedQuery(err error) *guardedSavedQueryError {
	var typed *bloodhound.SavedQueryFailure
	if errors.As(err, &typed) {
		return &guardedSavedQueryError{Stage: typed.Stage, Kind: typed.Outcome, Status: typed.Status}
	}
	return &guardedSavedQueryError{Stage: "lifecycle", Kind: bloodhound.UploadOutcomeAmbiguous}
}

// writeGuardedQueryOutcome atomically writes a 0600 summary for one native query workflow.
func writeGuardedQueryOutcome(path string, outcome *guardedSavedQueryOutcome) error {
	return writeGuardedJSON(path, outcome)
}

// writeGuardedJSON atomically writes only bounded structured receipt metadata.
func writeGuardedJSON(path string, document any) error {
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, ".gogatoz-query-receipts-*")
	if err != nil {
		return fmt.Errorf("create saved-query receipt summary: %w", err)
	}
	name := temporary.Name()
	defer os.Remove(name)
	encoded, err := json.Marshal(document)
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("encode saved-query receipt summary: %w", err)
	}
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure saved-query receipt summary: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write saved-query receipt summary: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync saved-query receipt summary: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close saved-query receipt summary: %w", err)
	}
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("saved-query receipt summary has no reserved output path")
	}
	if err := durablefile.Publish(name, path); err != nil {
		return fmt.Errorf("publish saved-query receipt summary: %w", err)
	}
	return nil
}

// installAllSavedQueries executes and counts the original interactive query operations without claiming unverified success.
func installAllSavedQueries(ctx context.Context, client *bloodhound.Client, queries []bloodhound.SavedQuery) error {
	accepted := 0
	failed := 0
	for _, query := range queries {
		if err := client.CreateSavedQuery(ctx, query); err != nil {
			failed++
			continue
		}
		accepted++
	}
	if failed == 0 {
		fmt.Printf("Installed %d saved queries.\n", accepted)
		return nil
	}
	return fmt.Errorf("saved query installation reported %d of %d accepted: %d failed", accepted, accepted+failed, failed)
}
