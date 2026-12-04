package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
)

// readSchemaOutcome decodes the dedicated schema operation receipt.
func readSchemaOutcome(t *testing.T, dbPath string) guardedUploadOutcome {
	t.Helper()
	contents, err := os.ReadFile(guardedSchemaReceiptPath(dbPath, uploadProbeReceiver))
	if err != nil {
		t.Fatal(err)
	}
	var outcome guardedUploadOutcome
	if err := json.Unmarshal(contents, &outcome); err != nil {
		t.Fatal(err)
	}
	return outcome
}

// TestGuardedSchemaPublishesGenericGraphCompletion verifies schema fallback is an explicit accepted mode.
func TestGuardedSchemaPublishesGenericGraphCompletion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	client := bloodhound.NewClient(server.URL, &bloodhound.BearerAuth{Token: "test"})
	client.HTTPClient = server.Client()
	path := filepath.Join(t.TempDir(), "results.db")
	if err := executeGuardedSchema(context.Background(), client, "123e4567-e89b-42d3-a456-426614174000", path); err != nil {
		t.Fatalf("fallback schema: %v", err)
	}
	outcome := readSchemaOutcome(t, path)
	if outcome.Outcome != "complete" || outcome.Mode != "bloodhound-schema" || outcome.HTTPStatus != http.StatusNotFound {
		t.Fatalf("schema receipt = %+v", outcome)
	}
}

// TestGuardedSchemaPublishesUncertainResponse verifies uncertain schema outcome with only one wire attempt.
func TestGuardedSchemaPublishesUncertainResponse(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := bloodhound.NewClient(server.URL, &bloodhound.BearerAuth{Token: "test"})
	client.HTTPClient = server.Client()
	path := filepath.Join(t.TempDir(), "results.db")
	if err := executeGuardedSchema(context.Background(), client, "123e4567-e89b-42d3-a456-426614174000", path); err == nil {
		t.Fatal("schema service error was accepted as success")
	}
	if calls != 1 {
		t.Fatalf("schema requests = %d, want one", calls)
	}
	outcome := readSchemaOutcome(t, path)
	if outcome.Outcome != "uncertain" || outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeAmbiguous || outcome.Error.Status != http.StatusServiceUnavailable {
		t.Fatalf("uncertain outcome = %+v", outcome)
	}
}

// schemaReceiptFixture publishes accepted schema observations without network access.
type schemaReceiptFixture struct {
	calls int
}

func (*schemaReceiptFixture) DestinationID() string { return fixtureDestination }

func TestGuardedSchemaRefusesDifferentDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.db")
	if err := executeGuardedSchema(t.Context(), &schemaReceiptFixture{}, uploadProbeReceiver, path); err != nil {
		t.Fatal(err)
	}
	other := bloodhound.NewClient("https://other.invalid", nil)
	if err := executeGuardedSchema(t.Context(), other, uploadProbeReceiver, path); err == nil {
		t.Fatal("completed schema reused on a different instance")
	}
	if got := readSchemaOutcome(t, path); got.Destination != fixtureDestination || got.Outcome != "complete" {
		t.Fatalf("foreign destination replaced original evidence: %+v", got)
	}
}

// UploadSchemaReceipt returns accepted native-looking schema evidence for one exact receiver.
func (f *schemaReceiptFixture) UploadSchemaReceipt(_ context.Context, receiver string) (*bloodhound.SchemaReceipt, error) {
	f.calls++
	return &bloodhound.SchemaReceipt{Destination: fixtureDestination, ReceiverOperationID: receiver, Mode: "bloodhound-schema", Stage: "end-accepted", HTTPStatus: http.StatusNoContent, Source: "cicd"}, nil
}

// TestGuardedSchemaReceiptPathsAreReceiverSpecific verifies one DB directory never overwrites another receiver's schema lineage.
func TestGuardedSchemaReceiptPathsAreReceiverSpecific(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.db")
	fixture := &schemaReceiptFixture{}
	receivers := []string{"123e4567-e89b-42d3-a456-426614174000", "123e4567-e89b-42d3-a456-426614174001"}
	for _, receiver := range receivers {
		if err := executeGuardedSchema(context.Background(), fixture, receiver, path); err != nil {
			t.Fatalf("schema for %s: %v", receiver, err)
		}
	}
	for _, receiver := range receivers {
		contents, err := os.ReadFile(filepath.Join(filepath.Dir(path), "bloodhound-schema-receipt-"+receiver+".json"))
		if err != nil {
			t.Fatalf("read receiver-specific schema receipt for %s: %v", receiver, err)
		}
		var outcome guardedUploadOutcome
		if err := json.Unmarshal(contents, &outcome); err != nil {
			t.Fatal(err)
		}
		if outcome.ReceiverOperationID != receiver || outcome.Outcome != "complete" {
			t.Fatalf("schema lineage = %+v, want receiver %s", outcome, receiver)
		}
	}
	if fixture.calls != 2 {
		t.Fatalf("schema calls = %d, want one per receiver", fixture.calls)
	}
}

// TestGuardedSchemaFencesLegacyUncertainOutcome verifies sparse historical uncertainty remains terminal and uncertain.
func TestGuardedSchemaFencesLegacyUncertainOutcome(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.db")
	legacy := &guardedUploadOutcome{
		SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: uploadProbeReceiver,
		Mode: "bloodhound-schema", Stage: "prepared", Outcome: "uncertain", Error: &guardedSavedQueryError{},
	}
	if err := writeGuardedJSON(legacyGuardedSchemaReceiptPath(path), legacy); err != nil {
		t.Fatal(err)
	}
	fixture := &schemaReceiptFixture{}
	if err := executeGuardedSchema(context.Background(), fixture, uploadProbeReceiver, path); err == nil {
		t.Fatal("legacy uncertain schema outcome allowed replay")
	}
	if fixture.calls != 0 {
		t.Fatalf("legacy uncertain schema outcome issued %d calls", fixture.calls)
	}
	outcome, err := readGuardedSchemaOutcome(legacyGuardedSchemaReceiptPath(path), uploadProbeReceiver, false)
	if err != nil || outcome == nil || outcome.Outcome != "uncertain" || outcome.Destination != "" {
		t.Fatalf("legacy uncertain schema outcome = %+v, want preserved uncertainty", outcome)
	}
}
