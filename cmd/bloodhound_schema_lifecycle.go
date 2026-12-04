package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
)

// guardedSchemaInstaller produces the native schema receipt without generic retries.
type guardedSchemaInstaller interface {
	UploadSchemaReceipt(ctx context.Context, receiver string) (*bloodhound.SchemaReceipt, error)
}

// configureGuardedAttemptFences binds native clients to the same resolved durable database directory.
func configureGuardedAttemptFences(client any, dbPath string) error {
	native, ok := client.(*bloodhound.Client)
	if !ok {
		return nil
	}
	fences, err := bloodhound.NewFileAttemptFenceStore(filepath.Dir(dbPath))
	if err != nil {
		return fmt.Errorf("configure BloodHound attempt fences: %w", err)
	}
	native.AttemptFences = fences
	return nil
}

// guardedReceiverReceiptPath preserves each established receipt stem while separating canonical receiver lineages.
func guardedReceiverReceiptPath(dbPath, stem, receiver string) string {
	return filepath.Join(filepath.Dir(dbPath), stem+"-"+receiver+".json")
}

// guardedSchemaReceiptPath returns one receiver's dedicated schema summary path.
func guardedSchemaReceiptPath(dbPath, receiver string) string {
	return guardedReceiverReceiptPath(dbPath, "bloodhound-schema-receipt", receiver)
}

// legacyGuardedSchemaReceiptPath returns the pre-receiver-specific schema summary path.
func legacyGuardedSchemaReceiptPath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "bloodhound-schema-receipt.json")
}

// executeGuardedSchema publishes acceptance or uncertainty from one native schema attempt.
func executeGuardedSchema(ctx context.Context, client guardedSchemaInstaller, receiver string, dbPath string) (runErr error) {
	if ctx == nil || client == nil || !validGuardedReceiver(receiver) || dbPath == "" || dbPath == ":memory:" {
		return fmt.Errorf("guarded BloodHound schema requires durable receipt storage and receiver identity")
	}
	if err := configureGuardedAttemptFences(client, dbPath); err != nil {
		return err
	}
	outcome := &guardedUploadOutcome{SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: receiver, Mode: "bloodhound-schema"}
	defer func() {
		outcome = buildGuardedUploadOutcome(outcome, runErr)
		runErr = errors.Join(runErr, writeGuardedJSON(guardedSchemaReceiptPath(dbPath, receiver), outcome))
	}()
	for _, candidate := range []struct {
		path          string
		ignoreForeign bool
	}{
		{path: guardedSchemaReceiptPath(dbPath, receiver)},
		{path: legacyGuardedSchemaReceiptPath(dbPath), ignoreForeign: true},
	} {
		prior, err := readGuardedSchemaOutcome(candidate.path, receiver, candidate.ignoreForeign)
		if err != nil {
			return err
		}
		if prior == nil {
			continue
		}
		if prior.Outcome == "complete" {
			outcome = prior
			return nil
		}
		outcome = prior
		return schemaFailureFromGuardedOutcome(prior)
	}
	receipt, err := client.UploadSchemaReceipt(ctx, receiver)
	if err != nil {
		return err
	}
	if receipt == nil {
		return fmt.Errorf("schema upload returned no receipt")
	}
	if receipt.ReceiverOperationID != receiver || receipt.Mode != "bloodhound-schema" {
		return fmt.Errorf("schema receipt receiver or operation identity mismatch")
	}
	outcome = &guardedUploadOutcome{
		SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: receiver, Mode: receipt.Mode,
		Stage: receipt.Stage, HTTPStatus: receipt.HTTPStatus, Outcome: "complete",
	}
	return nil
}

// readGuardedSchemaOutcome reads only a same-receiver legacy or current schema summary.
func readGuardedSchemaOutcome(path, receiver string, ignoreForeign bool) (*guardedUploadOutcome, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read guarded schema receipt: %w", err)
	}
	var outcome guardedUploadOutcome
	if err := json.Unmarshal(contents, &outcome); err != nil {
		return nil, fmt.Errorf("decode guarded schema receipt: %w", err)
	}
	if outcome.ReceiverOperationID != receiver {
		if ignoreForeign && validGuardedReceiver(outcome.ReceiverOperationID) {
			return nil, nil
		}
		return nil, fmt.Errorf("guarded schema receipt receiver mismatch")
	}
	if outcome.SchemaVersion != guardedQueryOutcomeVersion || outcome.Mode != "bloodhound-schema" {
		return nil, fmt.Errorf("guarded schema receipt operation mismatch")
	}
	return &outcome, nil
}

// schemaFailureFromGuardedOutcome conserves the prior phase's certainty without allowing mutation replay.
func schemaFailureFromGuardedOutcome(outcome *guardedUploadOutcome) error {
	stage, kind, status := "schema", bloodhound.UploadOutcomeAmbiguous, outcome.HTTPStatus
	if outcome.Error != nil {
		if outcome.Error.Stage != "" {
			stage = outcome.Error.Stage
		}
		if outcome.Error.Kind == bloodhound.UploadOutcomeDefinite && outcome.Outcome != "uncertain" {
			kind = bloodhound.UploadOutcomeDefinite
		}
		if outcome.Error.Status != 0 {
			status = outcome.Error.Status
		}
	}
	return &bloodhound.SavedQueryFailure{Stage: stage, Outcome: kind, Status: status}
}
