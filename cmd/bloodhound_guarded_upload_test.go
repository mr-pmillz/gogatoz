package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/mr-pmillz/gogatoz/pkg/store"
)

// phasedUploadFixture records each phased call and requires identical frozen metadata and native job identity.
type phasedUploadFixture struct {
	calls        []string
	expectedID   int64
	jobID        int64
	ambiguousEnd bool
}

var fixtureDestination = bloodhound.NewClient("https://bloodhound.invalid", nil).DestinationID()

func (*phasedUploadFixture) DestinationID() string { return fixtureDestination }

func (f *phasedUploadFixture) StartUpload(ctx context.Context, receiver, zipPath string) (*bloodhound.UploadReceipt, error) {
	f.calls = append(f.calls, "start")
	archive, err := os.ReadFile(zipPath)
	if err != nil {
		return nil, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(archive))
	return &bloodhound.UploadReceipt{Destination: fixtureDestination, ReceiverOperationID: receiver, NativeJobID: f.jobID, Stage: bloodhound.UploadStageStarted, ZipBytes: int64(len(archive)), ZipSHA256: digest, HTTPStatus: 201}, nil
}

func (f *phasedUploadFixture) UploadFile(ctx context.Context, prior *bloodhound.UploadReceipt, zipPath string) (*bloodhound.UploadReceipt, error) {
	f.calls = append(f.calls, "file")
	if prior == nil || prior.NativeJobID != f.expectedID {
		return nil, fmt.Errorf("unexpected file native identity: %+v", prior)
	}
	next := *prior
	next.NativeJobID = f.jobID
	next.Stage, next.HTTPStatus = bloodhound.UploadStageFileAccepted, 202
	return &next, nil
}

func (f *phasedUploadFixture) EndUpload(ctx context.Context, prior *bloodhound.UploadReceipt) (*bloodhound.UploadReceipt, error) {
	f.calls = append(f.calls, "end")
	if prior == nil || prior.NativeJobID != f.expectedID || prior.Stage != bloodhound.UploadStageFileAccepted {
		return nil, fmt.Errorf("unexpected end predecessor: %+v", prior)
	}
	if f.ambiguousEnd {
		return nil, &bloodhound.UploadError{Stage: bloodhound.UploadStageEndAccepted, Outcome: bloodhound.UploadOutcomeAmbiguous}
	}
	next := *prior
	next.Stage, next.HTTPStatus = bloodhound.UploadStageEndAccepted, 200
	return &next, nil
}

// uploadReceiptFixture creates an accepted start with no actual service or archive secret material.
func uploadReceiptFixture(t *testing.T, database *store.Store, receiver, zipPath string, stage string) {
	t.Helper()
	archive, err := readGuardedArchive(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	stages := []string{string(bloodhound.UploadStageStarted)}
	if stage == string(bloodhound.UploadStageFileAccepted) || stage == string(bloodhound.UploadStageEndAccepted) {
		stages = append(stages, string(bloodhound.UploadStageFileAccepted))
	}
	if stage == string(bloodhound.UploadStageEndAccepted) {
		stages = append(stages, string(bloodhound.UploadStageEndAccepted))
	}
	for _, currentStage := range stages {
		status := 201
		if currentStage == string(bloodhound.UploadStageFileAccepted) {
			status = 202
		} else if currentStage == string(bloodhound.UploadStageEndAccepted) {
			status = 200
		}
		if err := database.AppendBloodHoundUploadReceipt(context.Background(), store.BloodHoundUploadReceipt{
			Destination:         fixtureDestination,
			ReceiverOperationID: receiver, NativeJobID: 42, Stage: currentStage,
			ZipBytes: archive.bytes, ZipSHA256: archive.sha256, HTTPStatus: status,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// writeUploadFixture creates a tiny synthetic archive, not a credential file.
func writeUploadFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "archive.zip")
	if err := os.WriteFile(path, []byte("PK synthetic body"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// readUploadOutcome decodes the command's bounded native receipt summary.
func readUploadOutcome(t *testing.T, dbPath string) guardedUploadOutcome {
	t.Helper()
	data, err := os.ReadFile(guardedUploadReceiptPath(dbPath, uploadProbeReceiver))
	if err != nil {
		t.Fatal(err)
	}
	var outcome guardedUploadOutcome
	if err := json.Unmarshal(data, &outcome); err != nil {
		t.Fatal(err)
	}
	return outcome
}

// guardedUploadRoundTripFunc adapts a fake transport for the real phased BloodHound client.
type guardedUploadRoundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip executes the synthetic transport without external network access.
func (f guardedUploadRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// TestGuardedUploadStartsFilesEndsAndNeverReplays covers a complete first invocation and idempotent recovery.
func TestGuardedUploadStartsFilesEndsAndNeverReplays(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	archive := writeUploadFixture(t)
	fixture := &phasedUploadFixture{expectedID: 42, jobID: 42}
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	dbPath := filepath.Join(t.TempDir(), "results.db")
	if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err != nil {
		t.Fatalf("complete upload: %v", err)
	}
	if len(fixture.calls) != 3 {
		t.Fatalf("unexpected phase order: %v", fixture.calls)
	}
	if fixture.calls[0] != "start" || fixture.calls[1] != "file" || fixture.calls[2] != "end" {
		t.Fatalf("unexpected phase order: %v", fixture.calls)
	}
	outcome := readUploadOutcome(t, dbPath)
	if outcome.Outcome != "complete" || outcome.NativeJobID != 42 || outcome.Stage != string(bloodhound.UploadStageEndAccepted) || outcome.ZipSHA256 == "" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err != nil {
		t.Fatalf("completed resume: %v", err)
	}
	if len(fixture.calls) != 3 {
		t.Fatalf("completion reissued remote calls: %v", fixture.calls)
	}
	if err := os.WriteFile(archive, []byte("different archive metadata"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err == nil {
		t.Fatal("different archive reused the completed receiver")
	}
	if len(fixture.calls) != 3 {
		t.Fatalf("different archive reissued remote calls: %v", fixture.calls)
	}
}

// TestGuardedUploadResumesAtFileAndEnd verifies no new start after an accepted start or file.
func TestGuardedUploadResumesAtFileAndEnd(t *testing.T) {
	for _, stage := range []string{string(bloodhound.UploadStageStarted), string(bloodhound.UploadStageFileAccepted)} {
		t.Run(stage, func(t *testing.T) {
			database, _ := guardedQueryFixture(t)
			receiver := "123e4567-e89b-42d3-a456-426614174000"
			archive := writeUploadFixture(t)
			uploadReceiptFixture(t, database, receiver, archive, stage)
			fixture := &phasedUploadFixture{expectedID: 42, jobID: 42}
			dbPath := filepath.Join(t.TempDir(), "results.db")
			before := len(fixture.calls)
			if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err != nil {
				t.Fatalf("resume stage %s: %v", stage, err)
			}
			if len(fixture.calls)-before == 0 {
				t.Fatalf("no remote progress was recorded from accepted stage %s", stage)
			}
			for _, call := range fixture.calls {
				if call == "start" {
					t.Fatalf("accepted existing start replayed: %v", fixture.calls)
				}
			}
			outcome := readUploadOutcome(t, dbPath)
			if outcome.Outcome != "complete" || outcome.NativeJobID != 42 {
				t.Fatalf("resumed upload is incomplete: %+v", outcome)
			}
		})
	}
}

// TestGuardedUploadPreservesPartialReceiptOnAmbiguousEnd verifies end uncertainty is not misreported as success.
func TestGuardedUploadPreservesPartialReceiptOnAmbiguousEnd(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	archive := writeUploadFixture(t)
	uploadReceiptFixture(t, database, receiver, archive, string(bloodhound.UploadStageFileAccepted))
	fixture := &phasedUploadFixture{expectedID: 42, jobID: 42, ambiguousEnd: true}
	dbPath := filepath.Join(t.TempDir(), "results.db")
	err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath)
	if err == nil {
		t.Fatal("ambiguous end accepted as complete")
	}
	outcome := readUploadOutcome(t, dbPath)
	if outcome.Outcome != "uncertain" || outcome.Stage != string(bloodhound.UploadStageFileAccepted) || outcome.NativeJobID != 42 || outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeAmbiguous {
		t.Fatalf("uncertain outcome = %+v", outcome)
	}
	stored, err := database.GetBloodHoundUploadReceipt(context.Background(), receiver)
	if err != nil || stored.Stage != string(bloodhound.UploadStageFileAccepted) || stored.NativeJobID != 42 {
		t.Fatalf("failed to retain native receipt: %+v, %v", stored, err)
	}
}

// TestGuardedUploadRejectsNativeIDSubstitution refuses a different job ID before advancing.
func TestGuardedUploadRejectsNativeIDSubstitution(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	archive := writeUploadFixture(t)
	uploadReceiptFixture(t, database, receiver, archive, string(bloodhound.UploadStageStarted))
	fixture := &phasedUploadFixture{expectedID: 42, jobID: 17}
	dbPath := filepath.Join(t.TempDir(), "results.db")
	if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err == nil {
		t.Fatal("a different native job ID was accepted")
	}
	stored, err := database.GetBloodHoundUploadReceipt(context.Background(), receiver)
	if err != nil || stored.NativeJobID != 42 || stored.Stage != string(bloodhound.UploadStageStarted) {
		t.Fatalf("original native identity was overwritten: %+v, %v", stored, err)
	}
}

// TestGuardedUploadDurablyFencesEveryAmbiguousPhase verifies start, file and end are each attempted at most once across resumes.
func TestGuardedUploadDurablyFencesEveryAmbiguousPhase(t *testing.T) {
	for _, phase := range []string{"start", "file", "end"} {
		t.Run(phase, func(t *testing.T) {
			database, _ := guardedQueryFixture(t)
			receiver := "123e4567-e89b-42d3-a456-426614174000"
			archive := writeUploadFixture(t)
			seedStage := ""
			wantPath := "/api/v2/file-upload/start"
			switch phase {
			case "file":
				seedStage = string(bloodhound.UploadStageStarted)
				wantPath = "/api/v2/file-upload/42"
			case "end":
				seedStage = string(bloodhound.UploadStageFileAccepted)
				wantPath = "/api/v2/file-upload/42/end"
			}
			if seedStage != "" {
				uploadReceiptFixture(t, database, receiver, archive, seedStage)
			}
			attempts := 0
			client := bloodhound.NewClient("https://bloodhound.invalid", &bloodhound.BearerAuth{Token: "fixture"})
			client.HTTPClient = &http.Client{Transport: guardedUploadRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				attempts++
				if request.Method != http.MethodPost || request.URL.Path != wantPath {
					t.Errorf("request = %s %s, want POST %s", request.Method, request.URL.Path, wantPath)
				}
				return nil, errors.New("synthetic phased transport failure")
			})}
			dbPath := filepath.Join(t.TempDir(), "results.db")
			if err := executeGuardedUpload(context.Background(), client, receiver, archive, database, dbPath); err == nil {
				t.Fatal("ambiguous phased attempt error = nil")
			}
			if attempts != 1 {
				t.Fatalf("first %s attempt requests = %d, want exactly 1", phase, attempts)
			}

			assertAmbiguousUploadOutcome(t, dbPath, phase)

			assertChangedArchivePreservesEvidence(t, client, receiver, database, dbPath)
			if err := executeGuardedUpload(context.Background(), client, receiver, archive, database, dbPath); err == nil {
				t.Fatal("resume of ambiguous phased attempt error = nil")
			}
			if attempts != 1 {
				t.Fatalf("resume replayed %s phase: %d requests", phase, attempts)
			}
			assertAmbiguousUploadStoredReceipt(t, database, receiver, phase, seedStage)
		})
	}
}

func assertChangedArchivePreservesEvidence(t *testing.T, client phasedUploader, receiver string, database guardedUploadStore, dbPath string) {
	t.Helper()
	path := guardedUploadReceiptPath(dbPath, receiver)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	different := filepath.Join(t.TempDir(), "different.zip")
	if err := os.WriteFile(different, []byte("different archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executeGuardedUpload(t.Context(), client, receiver, different, database, dbPath); err == nil {
		t.Fatal("changed archive admitted while an earlier phase was uncertain")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("failed admission replaced the original evidence: %v", err)
	}
}

func TestGuardedUploadConcurrentCallersShareJob(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	dbPath, archive := filepath.Join(t.TempDir(), "receipts.db"), writeUploadFixture(t)
	client := &phasedUploadFixture{expectedID: 42, jobID: 42}
	start := make(chan struct{})
	const callers = 8
	results := make(chan error, callers)
	for range callers {
		go func() {
			<-start
			results <- executeGuardedUpload(t.Context(), client, uploadProbeReceiver, archive, database, dbPath)
		}()
	}
	close(start)
	for range callers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if fmt.Sprint(client.calls) != "[start file end]" {
		t.Fatalf("concurrent callers dispatched %v", client.calls)
	}
}

// assertAmbiguousUploadOutcome verifies the persisted attempt marker and uncertain public outcome.
func assertAmbiguousUploadOutcome(t *testing.T, dbPath, phase string) {
	t.Helper()
	document, err := os.ReadFile(guardedUploadReceiptPath(dbPath, uploadProbeReceiver))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(document, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["unverified_stage"] != phase {
		t.Fatalf("unverified phase marker = %v, want %q; document %s", fields["unverified_stage"], phase, document)
	}
	outcome := readUploadOutcome(t, dbPath)
	if outcome.Outcome != "uncertain" {
		t.Fatalf("ambiguous phase outcome = %+v, want uncertain", outcome)
	}
}

// assertAmbiguousUploadStoredReceipt verifies an ambiguous phase never fabricates or replaces an accepted native receipt.
func assertAmbiguousUploadStoredReceipt(t *testing.T, database *store.Store, receiver, phase, seedStage string) {
	t.Helper()
	stored, err := database.GetBloodHoundUploadReceipt(context.Background(), receiver)
	if err != nil {
		t.Fatal(err)
	}
	if seedStage == "" && stored != nil {
		t.Fatalf("ambiguous start fabricated accepted native receipt: %+v", stored)
	}
	if seedStage != "" && (stored == nil || stored.Stage != seedStage || stored.NativeJobID != 42) {
		t.Fatalf("ambiguous %s replaced accepted predecessor: %+v", phase, stored)
	}
}

// TestGuardedUploadFencesLegacyAmbiguousReceipts verifies pre-marker uncertain uploads remain terminal without replay.
func TestGuardedUploadFencesLegacyAmbiguousReceipts(t *testing.T) {
	for _, phase := range []string{"start", "file", "end"} {
		t.Run(phase, func(t *testing.T) {
			database, _ := guardedQueryFixture(t)
			receiver := "123e4567-e89b-42d3-a456-426614174000"
			archive := writeUploadFixture(t)
			frozen, err := readGuardedArchive(archive)
			if err != nil {
				t.Fatal(err)
			}
			legacy := &guardedUploadOutcome{
				SchemaVersion:       guardedQueryOutcomeVersion,
				ReceiverOperationID: receiver,
				Mode:                "bloodhound-upload",
				Stage:               "prepared",
				Outcome:             "uncertain",
			}
			seedStage := ""
			switch phase {
			case "start":
				legacy.Error = &guardedSavedQueryError{Stage: string(bloodhound.UploadStageStarted), Kind: bloodhound.UploadOutcomeAmbiguous}
			case "file":
				seedStage = string(bloodhound.UploadStageStarted)
				legacy.Error = &guardedSavedQueryError{Stage: string(bloodhound.UploadStageFileAccepted), Kind: bloodhound.UploadOutcomeAmbiguous}
			case "end":
				seedStage = string(bloodhound.UploadStageFileAccepted)
				legacy.Error = &guardedSavedQueryError{Stage: string(bloodhound.UploadStageEndAccepted), Kind: bloodhound.UploadOutcomeAmbiguous}
			}
			if seedStage != "" {
				uploadReceiptFixture(t, database, receiver, archive, seedStage)
				legacy.NativeJobID = 42
				legacy.Stage = seedStage
				legacy.ZipBytes = frozen.bytes
				legacy.ZipSHA256 = frozen.sha256
			}
			dbPath := filepath.Join(t.TempDir(), "results.db")
			if err := writeGuardedJSON(filepath.Join(filepath.Dir(dbPath), "bloodhound-upload-receipt.json"), legacy); err != nil {
				t.Fatal(err)
			}
			fixture := &phasedUploadFixture{expectedID: 42, jobID: 42}
			if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err == nil {
				t.Fatal("legacy ambiguous receipt resumed without error")
			}
			if len(fixture.calls) != 0 {
				t.Fatalf("legacy ambiguous %s replayed native mutations: %v", phase, fixture.calls)
			}
			outcome, err := readGuardedUploadAttempt(guardedUploadReceiptPath(dbPath, receiver), legacyGuardedUploadReceiptPath(dbPath), receiver)
			if err != nil || outcome == nil || outcome.Outcome != "uncertain" || outcome.UnverifiedStage != phase {
				t.Fatalf("legacy ambiguous outcome = %+v, want preserved uncertain %s", outcome, phase)
			}
		})
	}
}

// TestGuardedUploadSkipsSupersededAttemptMarker proves an accepted native stage is never mistaken for an unverified retry fence.
func TestGuardedUploadSkipsSupersededAttemptMarker(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	receiver := "123e4567-e89b-42d3-a456-426614174000"
	archive := writeUploadFixture(t)
	uploadReceiptFixture(t, database, receiver, archive, string(bloodhound.UploadStageStarted))
	frozen, err := readGuardedArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "results.db")
	stale := &guardedUploadOutcome{
		Destination:         fixtureDestination,
		SchemaVersion:       guardedQueryOutcomeVersion,
		ReceiverOperationID: receiver,
		Mode:                "bloodhound-upload",
		Stage:               "prepared",
		ZipBytes:            frozen.bytes,
		ZipSHA256:           frozen.sha256,
		Outcome:             "uncertain",
		UnverifiedStage:     "start",
	}
	if err := writeGuardedJSON(filepath.Join(filepath.Dir(dbPath), "bloodhound-upload-receipt.json"), stale); err != nil {
		t.Fatal(err)
	}
	fixture := &phasedUploadFixture{expectedID: 42, jobID: 42}
	if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err != nil {
		t.Fatalf("resume with superseded start marker: %v", err)
	}
	if len(fixture.calls) != 2 || fixture.calls[0] != "file" || fixture.calls[1] != "end" {
		t.Fatalf("accepted start was replayed or file/end skipped: %v", fixture.calls)
	}
}

// TestGuardedUploadReceiptPathsAreReceiverSpecific proves foreign receivers share neither summaries nor attempt fences.
func TestGuardedUploadReceiptPathsAreReceiverSpecific(t *testing.T) {
	database, _ := guardedQueryFixture(t)
	archive := writeUploadFixture(t)
	dbPath := filepath.Join(t.TempDir(), "results.db")
	foreignLegacy := &guardedUploadOutcome{
		SchemaVersion: guardedQueryOutcomeVersion, ReceiverOperationID: "123e4567-e89b-42d3-a456-426614174002",
		Mode: "bloodhound-upload", Stage: "prepared", Outcome: "uncertain", UnverifiedStage: "start",
	}
	if err := writeGuardedJSON(filepath.Join(filepath.Dir(dbPath), "bloodhound-upload-receipt.json"), foreignLegacy); err != nil {
		t.Fatal(err)
	}
	receivers := []string{"123e4567-e89b-42d3-a456-426614174000", "123e4567-e89b-42d3-a456-426614174001"}
	for _, receiver := range receivers {
		fixture := &phasedUploadFixture{expectedID: 42, jobID: 42}
		if err := executeGuardedUpload(context.Background(), fixture, receiver, archive, database, dbPath); err != nil {
			t.Fatalf("upload for %s: %v", receiver, err)
		}
		if len(fixture.calls) != 3 {
			t.Fatalf("foreign receiver was blocked by prior evidence: %v", fixture.calls)
		}
	}
	for _, receiver := range receivers {
		contents, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), "bloodhound-upload-receipt-"+receiver+".json"))
		if err != nil {
			t.Fatalf("read receiver-specific upload receipt for %s: %v", receiver, err)
		}
		var outcome guardedUploadOutcome
		if err := json.Unmarshal(contents, &outcome); err != nil {
			t.Fatal(err)
		}
		if outcome.ReceiverOperationID != receiver || outcome.Outcome != "complete" {
			t.Fatalf("upload lineage = %+v, want receiver %s", outcome, receiver)
		}
	}
}
