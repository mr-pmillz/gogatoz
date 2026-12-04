package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/mr-pmillz/gogatoz/pkg/store"
)

// guardedQueryFake creates native-looking accepted observations without a live BloodHound service.
type guardedQueryFake struct {
	calls   int
	failAt  int
	outcome bloodhound.UploadOutcome
	status  int
}

func (*guardedQueryFake) DestinationID() string { return fixtureDestination }

func (f *guardedQueryFake) InstallSavedQuery(ctx context.Context, receiver string, receipts bloodhound.SavedQueryReceiptStore, query bloodhound.SavedQuery) (*store.BloodHoundQueryReceipt, error) {
	f.calls++
	body, _ := json.Marshal(query)
	id := int64(f.calls)
	record := store.BloodHoundQueryReceipt{
		Destination:         fixtureDestination,
		ReceiverOperationID: receiver, QueryName: query.Name, QuerySHA256: fmt.Sprintf("%x", sha256.Sum256(body)),
		NewQueryID: &id, HTTPStatus: 201, Outcome: "created",
	}
	if f.failAt == f.calls {
		record.Outcome = "rejected"
		if f.outcome == bloodhound.UploadOutcomeAmbiguous {
			record.Outcome = "uncertain"
		}
		record.HTTPStatus = f.status
	}
	if err := receipts.AppendBloodHoundQueryReceipt(ctx, record); err != nil {
		return nil, err
	}
	if f.failAt == f.calls {
		return &record, &bloodhound.SavedQueryFailure{Stage: "create", Outcome: f.outcome, Status: f.status}
	}
	return &record, nil
}

// guardedQueryFixture creates two native query templates and an in-memory receipt store.
func guardedQueryFixture(t *testing.T) (*store.Store, []bloodhound.SavedQuery) {
	t.Helper()
	database, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database, bloodhound.AttackPathQueries()
}

// decodeGuardedQueryOutcome reads only the test's generated bounded JSON receipt.
func decodeGuardedQueryOutcome(t *testing.T, path string) guardedSavedQueryOutcome {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result guardedSavedQueryOutcome
	if err := json.Unmarshal(contents, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// TestGuardedQueriesPublishAcceptedObservations proves exact accepted counts and native receipts.
func TestGuardedQueriesPublishAcceptedObservations(t *testing.T) {
	database, queries := guardedQueryFixture(t)
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	fake := &guardedQueryFake{}
	dir := t.TempDir()
	if err := executeGuardedQueries(context.Background(), fake, queries, receiver, database, filepath.Join(dir, "results.db")); err != nil {
		t.Fatalf("execute accepted queries: %v", err)
	}
	outcome := decodeGuardedQueryOutcome(t, guardedQueryReceiptPath(filepath.Join(dir, "results.db"), uploadProbeReceiver))
	if outcome.Outcome != "complete" || outcome.Accepted != len(queries) || outcome.Expected != len(queries) || len(outcome.Records) != len(queries) {
		t.Fatalf("accepted summary = %+v", outcome)
	}
	if outcome.ReceiverOperationID != receiver || outcome.SchemaVersion != guardedQueryOutcomeVersion {
		t.Fatalf("receiver identity mismatch = %+v", outcome)
	}
	for _, receipt := range outcome.Records {
		if receipt.Outcome != "created" || receipt.NewQueryID == nil || *receipt.NewQueryID <= 0 || receipt.ReceiverOperationID != receiver {
			t.Fatalf("incorrect native observation = %+v", receipt)
		}
	}
}

// TestGuardedQueriesPublishesPartialAndDefiniteOutcomes preserves successful evidence before a failed query.
func TestGuardedQueriesPublishesPartialAndDefiniteOutcomes(t *testing.T) {
	database, queries := guardedQueryFixture(t)
	fake := &guardedQueryFake{failAt: 2, outcome: bloodhound.UploadOutcomeDefinite, status: 403}
	dir := t.TempDir()
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	err := executeGuardedQueries(context.Background(), fake, queries, receiver, database, filepath.Join(dir, "results.db"))
	if err == nil {
		t.Fatal("query rejection was ignored")
	}
	outcome := decodeGuardedQueryOutcome(t, guardedQueryReceiptPath(filepath.Join(dir, "results.db"), uploadProbeReceiver))
	if outcome.Outcome != "partial" || outcome.Accepted != 1 || len(outcome.Records) != 2 {
		t.Fatalf("partial summary = %+v", outcome)
	}
	if outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeDefinite || outcome.Error.Status != 403 {
		t.Fatalf("definite failure missing = %+v", outcome.Error)
	}
	if outcome.Records[1].Outcome != "rejected" || fake.calls != 2 {
		t.Fatalf("continuation after rejection = %d calls, records %v", fake.calls, outcome.Records)
	}
}

// TestGuardedQueriesPublishesUncertainOutcome verifies ambiguous create response handling without false success.
func TestGuardedQueriesPublishesUncertainOutcome(t *testing.T) {
	database, queries := guardedQueryFixture(t)
	fake := &guardedQueryFake{failAt: 1, outcome: bloodhound.UploadOutcomeAmbiguous, status: 503}
	dir := t.TempDir()
	err := executeGuardedQueries(context.Background(), fake, queries, "123e4567-e89b-42d3-a456-426614174000", database, filepath.Join(dir, "results.db"))
	if err == nil {
		t.Fatal("ambiguous mutation accepted as successful")
	}
	outcome := decodeGuardedQueryOutcome(t, guardedQueryReceiptPath(filepath.Join(dir, "results.db"), uploadProbeReceiver))
	if outcome.Outcome != "uncertain" || outcome.Accepted != 0 || outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeAmbiguous {
		t.Fatalf("uncertain summary = %+v", outcome)
	}
}

// TestGuardedQueriesRequireDurableState refuses to execute without an admission identity and store.
func TestGuardedQueriesRequireDurableState(t *testing.T) {
	if err := executeGuardedQueries(context.Background(), nil, nil, "", nil, ":memory:"); err == nil {
		t.Fatal("guard allowed an unauthenticated, non-durable operation")
	}
}

// TestGuardedQueriesRejectsDuplicateExactNamesBeforeMutation verifies command input cannot replace the same name twice.
func TestGuardedQueriesRejectsDuplicateExactNamesBeforeMutation(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	queries := []bloodhound.SavedQuery{
		{Name: "duplicate-input", Query: "MATCH (n) RETURN n"},
		{Name: "duplicate-input", Query: "MATCH (n) RETURN n"},
	}
	fake := &guardedQueryFake{}
	err := executeGuardedQueries(context.Background(), fake, queries, uploadProbeReceiver, database, filepath.Join(t.TempDir(), "results.db"))
	if err == nil {
		t.Fatal("duplicate exact input names were accepted")
	}
	if fake.calls != 0 {
		t.Fatalf("duplicate exact input names reached %d native calls", fake.calls)
	}
}

// TestGuardedQueryReceiptPathsAreReceiverSpecific verifies query summaries and foreign legacy evidence are lineage-scoped.
func TestGuardedQueryReceiptPathsAreReceiverSpecific(t *testing.T) {
	database, queries := guardedQueryFixture(t)
	queries = queries[:1]
	dbPath := filepath.Join(t.TempDir(), "results.db")
	legacy := &guardedSavedQueryOutcome{
		SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: "123e4567-e89b-42d3-a456-426614174002", Outcome: "uncertain",
	}
	if err := writeGuardedJSON(filepath.Join(filepath.Dir(dbPath), "bloodhound-queries-receipts.json"), legacy); err != nil {
		t.Fatal(err)
	}
	receivers := []string{uploadProbeReceiver, "123e4567-e89b-42d3-a456-426614174001"}
	for _, receiver := range receivers {
		fake := &guardedQueryFake{}
		if err := executeGuardedQueries(context.Background(), fake, queries, receiver, database, dbPath); err != nil {
			t.Fatalf("queries for %s: %v", receiver, err)
		}
		if fake.calls != 1 {
			t.Fatalf("foreign legacy evidence blocked queries for %s: %d calls", receiver, fake.calls)
		}
	}
	for _, receiver := range receivers {
		contents, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), "bloodhound-queries-receipts-"+receiver+".json"))
		if err != nil {
			t.Fatalf("read receiver-specific query summary for %s: %v", receiver, err)
		}
		var outcome guardedSavedQueryOutcome
		if err := json.Unmarshal(contents, &outcome); err != nil {
			t.Fatal(err)
		}
		if outcome.ReceiverOperationID != receiver || outcome.Outcome != "complete" {
			t.Fatalf("query lineage = %+v, want receiver %s", outcome, receiver)
		}
	}
}

// TestGuardedQueriesFencesLegacyUncertainOutcome verifies pre-receiver-path uncertain evidence cannot permit replay.
func TestGuardedQueriesFencesLegacyUncertainOutcome(t *testing.T) {
	database, queries := guardedQueryFixture(t)
	queries = queries[:1]
	dbPath := filepath.Join(t.TempDir(), "results.db")
	legacy := &guardedSavedQueryOutcome{SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: uploadProbeReceiver, Outcome: "uncertain"}
	if err := writeGuardedJSON(filepath.Join(filepath.Dir(dbPath), "bloodhound-queries-receipts.json"), legacy); err != nil {
		t.Fatal(err)
	}
	fake := &guardedQueryFake{}
	if err := executeGuardedQueries(context.Background(), fake, queries, uploadProbeReceiver, database, dbPath); err == nil {
		t.Fatal("legacy uncertain query summary allowed new native work")
	}
	if fake.calls != 0 {
		t.Fatalf("legacy uncertain query summary permitted %d calls", fake.calls)
	}
}

// TestBuildGuardedQueryOutcomeAcceptedDeleteIsPartial verifies accepted destructive progress is not reported as a clean rejection.
func TestBuildGuardedQueryOutcomeAcceptedDeleteIsPartial(t *testing.T) {
	deleteStatus := http.StatusNoContent
	outcome := &guardedSavedQueryOutcome{Expected: 1, Records: []store.BloodHoundQueryReceipt{{
		Outcome: "rejected", PreviousDeleteStatus: &deleteStatus,
	}}}
	failure := &bloodhound.SavedQueryFailure{Stage: "create", Outcome: bloodhound.UploadOutcomeDefinite, Status: http.StatusBadRequest}
	result := buildGuardedQueryOutcome(outcome, failure)
	if result.Outcome != "partial" {
		t.Fatalf("accepted-delete create rejection outcome = %q, want partial", result.Outcome)
	}
	if result.Error == nil || result.Error.Kind != bloodhound.UploadOutcomeDefinite {
		t.Fatalf("accepted-delete failure classification = %+v, want definite", result.Error)
	}
}

func TestGuardedQueryRejectedDeleteHasNoAcceptedProgress(t *testing.T) {
	status := http.StatusForbidden
	outcome := &guardedSavedQueryOutcome{Expected: 1, Records: []store.BloodHoundQueryReceipt{{
		Outcome: "rejected", PreviousDeleteStatus: &status,
	}}}
	failure := &bloodhound.SavedQueryFailure{Stage: "delete", Outcome: bloodhound.UploadOutcomeDefinite, Status: status}
	if got := buildGuardedQueryOutcome(outcome, failure); got.Outcome != "rejected" {
		t.Fatalf("403 DELETE yielded %q", got.Outcome)
	}
}
