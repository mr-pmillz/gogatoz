package bloodhound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testReceiverOperationID = "123e4567-e89b-42d3-a456-426614174000"

func TestUploadRefusesForeignAndUnboundNativeIDs(t *testing.T) {
	first := NewClient("https://EXAMPLE.invalid:443/tenant/", nil)
	same := NewClient("https://example.invalid/tenant", nil)
	other := NewClient("https://example.invalid/other", &BearerAuth{Token: "fixture"})
	if first.DestinationID() != same.DestinationID() || first.DestinationID() == other.DestinationID() {
		t.Fatal("destination identity must normalize origin and preserve base path")
	}
	other.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("used foreign native ID")
		return nil, nil
	})}
	data := []byte("synthetic archive")
	path := writeUploadFixture(t, "data.zip", data)
	for _, dest := range []string{"", first.DestinationID()} {
		prior := startedUploadReceipt(data)
		prior.Destination = dest
		if _, err := other.UploadFile(t.Context(), prior, path); err == nil {
			t.Fatal("accepted foreign file receipt")
		}
		prior.Stage, prior.HTTPStatus = UploadStageFileAccepted, http.StatusAccepted
		if _, err := other.EndUpload(t.Context(), prior); err == nil {
			t.Fatal("accepted foreign end receipt")
		}
	}
}

// writeUploadFixture creates a local archive fixture for phased upload tests.
func writeUploadFixture(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write upload fixture: %v", err)
	}
	return path
}

// startedUploadReceipt returns valid frozen metadata for a not-yet-uploaded archive.
func startedUploadReceipt(archive []byte) *UploadReceipt {
	digest := sha256.Sum256(archive)
	return &UploadReceipt{
		Destination:         NewClient("https://bloodhound.invalid", nil).DestinationID(),
		ReceiverOperationID: testReceiverOperationID,
		NativeJobID:         42,
		Stage:               UploadStageStarted,
		ZipBytes:            int64(len(archive)),
		ZipSHA256:           hex.EncodeToString(digest[:]),
		HTTPStatus:          http.StatusCreated,
	}
}

// fileAcceptedUploadReceipt returns valid frozen metadata for an accepted archive upload.
func fileAcceptedUploadReceipt(archive []byte) *UploadReceipt {
	receipt := startedUploadReceipt(archive)
	receipt.Stage = UploadStageFileAccepted
	receipt.HTTPStatus = http.StatusAccepted
	return receipt
}

// requireUploadError asserts the sanitized type, stage, and outcome of a phased failure.
func requireUploadError(
	t *testing.T,
	err error,
	stage UploadStage,
	outcome UploadOutcome,
) *UploadError {
	t.Helper()
	if err == nil {
		t.Fatal("phased upload error = nil")
	}
	var uploadErr *UploadError
	if !errors.As(err, &uploadErr) {
		t.Fatalf("phased upload error type = %T, want *UploadError", err)
	}
	if uploadErr.Stage != stage || uploadErr.Outcome != outcome {
		t.Fatalf(
			"phased upload error = stage %q outcome %q, want stage %q outcome %q",
			uploadErr.Stage,
			uploadErr.Outcome,
			stage,
			outcome,
		)
	}
	return uploadErr
}

// encodedStartID builds a bounded BloodHound start response fixture with the requested native ID.
func encodedStartID(t *testing.T, nativeJobID int64) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"data": map[string]any{"id": nativeJobID}})
	if err != nil {
		t.Fatalf("marshal start response fixture: %v", err)
	}
	return body
}

// uploadRequestExpectation describes one ordered request and its local test response.
type uploadRequestExpectation struct {
	name        string
	path        string
	contentType string
	body        []byte
	status      int
	response    []byte
}

// newUploadSequenceServer verifies requests against an ordered fixture and records their names.
func newUploadSequenceServer(
	t *testing.T,
	expectations []uploadRequestExpectation,
	sequence *[]string,
) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := len(*sequence)
		if index >= len(expectations) {
			t.Errorf("unexpected extra request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusConflict)
			return
		}
		expectation := expectations[index]
		*sequence = append(*sequence, expectation.name)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read %s body: %v", expectation.name, err)
		}
		if r.Method != http.MethodPost || r.URL.Path != expectation.path {
			t.Errorf(
				"%s request = %s %s, want POST %s",
				expectation.name,
				r.Method,
				r.URL.Path,
				expectation.path,
			)
		}
		if got := r.Header.Get("Content-Type"); got != expectation.contentType {
			t.Errorf("%s Content-Type = %q, want %q", expectation.name, got, expectation.contentType)
		}
		if !bytes.Equal(body, expectation.body) {
			t.Errorf("%s body = %q, want %q", expectation.name, body, expectation.body)
		}
		w.WriteHeader(expectation.status)
		if len(expectation.response) > 0 {
			if _, err := w.Write(expectation.response); err != nil {
				t.Errorf("write %s response: %v", expectation.name, err)
			}
		}
	}))
}

// TestClientStartUpload verifies the accepted start response and frozen archive metadata.
func TestClientStartUpload(t *testing.T) {
	archive := []byte("PK test archive")
	digest := sha256.Sum256(archive)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != uploadStartPath {
			t.Errorf("request = %s %s, want POST %s", r.Method, r.URL.Path, uploadStartPath)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q, want existing bearer authentication", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read start body: %v", err)
		}
		if string(body) != "{}" {
			t.Errorf("start body = %q, want {}", body)
		}
		w.WriteHeader(http.StatusCreated)
		if err := json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": 42}}); err != nil {
			t.Errorf("write start response: %v", err)
		}
	}))
	defer srv.Close()

	zipPath := writeUploadFixture(t, "graph.zip", archive)
	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	receipt, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
	if err != nil {
		t.Fatalf("StartUpload() error = %v", err)
	}
	want := UploadReceipt{
		Destination:         client.DestinationID(),
		ReceiverOperationID: testReceiverOperationID,
		NativeJobID:         42,
		Stage:               UploadStageStarted,
		ZipBytes:            int64(len(archive)),
		ZipSHA256:           hex.EncodeToString(digest[:]),
		HTTPStatus:          http.StatusCreated,
	}
	if receipt == nil || *receipt != want {
		t.Fatalf("StartUpload() receipt = %+v, want %+v", receipt, want)
	}
}

// TestClientStartUploadDoesNotRetry5xx verifies that one failed phased start is never replayed.
func TestClientStartUploadDoesNotRetry5xx(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	zipPath := writeUploadFixture(t, "graph.zip", []byte("PK test archive"))
	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	receipt, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
	if err == nil {
		t.Fatal("StartUpload() error = nil, want ambiguous upload error")
	}
	if receipt != nil {
		t.Fatalf("StartUpload() receipt = %+v, want nil", receipt)
	}
	if attempts != 1 {
		t.Fatalf("start attempts = %d, want exactly 1", attempts)
	}

	var uploadErr *UploadError
	if !errors.As(err, &uploadErr) {
		t.Fatalf("StartUpload() error type = %T, want *UploadError", err)
	}
	if uploadErr.Stage != UploadStageStarted {
		t.Errorf("error stage = %q, want %q", uploadErr.Stage, UploadStageStarted)
	}
	if uploadErr.Outcome != UploadOutcomeAmbiguous {
		t.Errorf("error outcome = %q, want %q", uploadErr.Outcome, UploadOutcomeAmbiguous)
	}
}

// TestClientPhasedUploadSequence verifies exact native job identity, request order, and bodies.
func TestClientPhasedUploadSequence(t *testing.T) {
	archive := []byte("PK exact request bytes")
	digest := sha256.Sum256(archive)
	sequence := []string{}
	srv := newUploadSequenceServer(t, []uploadRequestExpectation{
		{
			name:        "start",
			path:        uploadStartPath,
			contentType: "application/json",
			body:        []byte("{}"),
			status:      http.StatusCreated,
			response:    encodedStartID(t, 9001),
		},
		{
			name:        "file:9001",
			path:        "/api/v2/file-upload/9001",
			contentType: "application/zip",
			body:        archive,
			status:      http.StatusAccepted,
		},
		{
			name:        "end:9001",
			path:        "/api/v2/file-upload/9001/end",
			contentType: "application/json",
			body:        []byte("{}"),
			status:      http.StatusNoContent,
		},
	}, &sequence)
	defer srv.Close()

	zipPath := writeUploadFixture(t, "graph.ZIP", archive)
	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	started, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
	if err != nil {
		t.Fatalf("StartUpload() error = %v", err)
	}
	startedSnapshot := *started

	fileAccepted, err := client.UploadFile(context.Background(), started, zipPath)
	if err != nil {
		t.Fatalf("UploadFile() error = %v", err)
	}
	fileWant := startedSnapshot
	fileWant.Stage = UploadStageFileAccepted
	fileWant.HTTPStatus = http.StatusAccepted
	if fileAccepted == nil || *fileAccepted != fileWant {
		t.Fatalf("UploadFile() receipt = %+v, want %+v", fileAccepted, fileWant)
	}
	if *started != startedSnapshot {
		t.Fatalf("UploadFile() mutated prior receipt: got %+v, want %+v", started, startedSnapshot)
	}

	ended, err := client.EndUpload(context.Background(), fileAccepted)
	if err != nil {
		t.Fatalf("EndUpload() error = %v", err)
	}
	endWant := fileWant
	endWant.Stage = UploadStageEndAccepted
	endWant.HTTPStatus = http.StatusNoContent
	if ended == nil || *ended != endWant {
		t.Fatalf("EndUpload() receipt = %+v, want %+v", ended, endWant)
	}

	wantSequence := []string{"start", "file:9001", "end:9001"}
	if !slices.Equal(sequence, wantSequence) {
		t.Fatalf("request sequence = %v, want %v", sequence, wantSequence)
	}
	if fileAccepted.ZipBytes != int64(len(archive)) || fileAccepted.ZipSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("frozen archive metadata changed: %+v", fileAccepted)
	}
}

// TestClientUploadFileFrozenMismatchDoesNotSend verifies resume rejects substituted archive bytes.
func TestClientUploadFileFrozenMismatchDoesNotSend(t *testing.T) {
	original := []byte("PK-original")
	modified := []byte("PK-replaced")
	if len(original) != len(modified) {
		t.Fatal("test fixtures must have equal lengths to exercise digest mismatch")
	}
	zipPath := writeUploadFixture(t, "graph.zip", original)
	if err := os.WriteFile(zipPath, modified, 0o600); err != nil {
		t.Fatalf("substitute upload fixture: %v", err)
	}
	attempts := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	prior := startedUploadReceipt(original)
	prior.Destination = client.DestinationID()
	snapshot := *prior
	receipt, err := client.UploadFile(context.Background(), prior, zipPath)
	requireUploadError(t, err, UploadStageFileAccepted, UploadOutcomeAmbiguous)
	if receipt != nil {
		t.Fatalf("UploadFile() receipt = %+v, want nil", receipt)
	}
	if attempts != 0 {
		t.Fatalf("file attempts = %d, want no request", attempts)
	}
	if *prior != snapshot {
		t.Fatalf("UploadFile() changed prior receipt to %+v, want %+v", prior, snapshot)
	}
}

// TestClientStartUploadRejectsOversizedZIP verifies oversized input never reaches the server.
func TestClientStartUploadRejectsOversizedZIP(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "oversize.zip")
	file, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create oversized fixture: %v", err)
	}
	if err := file.Truncate(maxUploadZIPBytes + 1); err != nil {
		_ = file.Close()
		t.Fatalf("size oversized fixture: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close oversized fixture: %v", err)
	}
	attempts := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	receipt, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
	uploadErr := requireUploadError(t, err, UploadStageStarted, UploadOutcomeAmbiguous)
	if receipt != nil {
		t.Fatalf("StartUpload() receipt = %+v, want nil", receipt)
	}
	if attempts != 0 {
		t.Fatalf("start attempts = %d, want no request", attempts)
	}
	if strings.Contains(uploadErr.Error(), zipPath) {
		t.Fatalf("StartUpload() error leaks local path: %q", uploadErr.Error())
	}
}

// phasedUploadOperation describes one phased call and the receipt it must preserve.
type phasedUploadOperation struct {
	name   string
	stage  UploadStage
	prior  *UploadReceipt
	invoke func(context.Context, *Client) (*UploadReceipt, error)
}

// uploadHTTPFailure describes a local response status and its required outcome classification.
type uploadHTTPFailure struct {
	name    string
	status  int
	outcome UploadOutcome
}

// verifyPhasedUploadFailure verifies no replay, no new receipt, preserved metadata, and sanitized errors.
func verifyPhasedUploadFailure(
	t *testing.T,
	operation phasedUploadOperation,
	zipPath string,
	failure uploadHTTPFailure,
) {
	t.Helper()
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(failure.status)
		if _, err := w.Write([]byte("response-payload-not-in-error")); err != nil {
			t.Errorf("write rejection response: %v", err)
		}
	}))
	defer srv.Close()

	const token = "credential-value-not-in-error" //nolint:gosec // fake fixture credential
	client := NewClient(srv.URL, &BearerAuth{Token: token})
	client.MaxRetries = 8
	var priorSnapshot UploadReceipt
	if operation.prior != nil {
		operation.prior.Destination = client.DestinationID()
		priorSnapshot = *operation.prior
	}
	receipt, err := operation.invoke(context.Background(), client)
	uploadErr := requireUploadError(t, err, operation.stage, failure.outcome)
	if receipt != nil {
		t.Fatalf("phased upload receipt = %+v, want nil", receipt)
	}
	if attempts != 1 {
		t.Fatalf("mutation attempts = %d, want exactly 1", attempts)
	}
	if operation.prior != nil && *operation.prior != priorSnapshot {
		t.Fatalf("prior receipt changed to %+v, want %+v", operation.prior, priorSnapshot)
	}
	message := uploadErr.Error()
	for _, secret := range []string{token, "response-payload-not-in-error", srv.URL, zipPath} {
		if strings.Contains(message, secret) {
			t.Errorf("sanitized error %q contains %q", message, secret)
		}
	}
	if len(message) > 128 {
		t.Errorf("sanitized error length = %d, want bounded <=128", len(message))
	}
}

// TestClientPhasedUploadFailureOutcomes verifies rejection classification and no-replay behavior.
func TestClientPhasedUploadFailureOutcomes(t *testing.T) {
	archive := []byte("PK failure fixture")
	zipPath := writeUploadFixture(t, "graph.zip", archive)
	started := startedUploadReceipt(archive)
	fileAccepted := fileAcceptedUploadReceipt(archive)
	operations := []phasedUploadOperation{
		{
			name:  "start",
			stage: UploadStageStarted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.StartUpload(ctx, testReceiverOperationID, zipPath)
			},
		},
		{
			name:  "file",
			stage: UploadStageFileAccepted,
			prior: started,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.UploadFile(ctx, started, zipPath)
			},
		},
		{
			name:  "end",
			stage: UploadStageEndAccepted,
			prior: fileAccepted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.EndUpload(ctx, fileAccepted)
			},
		},
	}
	statuses := []uploadHTTPFailure{
		{name: "definite", status: http.StatusConflict, outcome: UploadOutcomeDefinite},
		{name: "rate limited", status: http.StatusTooManyRequests, outcome: UploadOutcomeDefinite},
		{name: "ambiguous", status: http.StatusServiceUnavailable, outcome: UploadOutcomeAmbiguous},
	}

	for _, operation := range operations {
		for _, status := range statuses {
			t.Run(operation.name+"/"+status.name, func(t *testing.T) {
				verifyPhasedUploadFailure(t, operation, zipPath, status)
			})
		}
	}
}

// TestClientPhasedUploadDoesNotRetryTransportErrors verifies every receiver-aware phase makes one attempt even with legacy retries configured.
func TestClientPhasedUploadDoesNotRetryTransportErrors(t *testing.T) {
	archive := []byte("PK transport fixture")
	zipPath := writeUploadFixture(t, "graph.zip", archive)
	operations := []phasedUploadOperation{
		{
			name:  "start",
			stage: UploadStageStarted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.StartUpload(ctx, testReceiverOperationID, zipPath)
			},
		},
		{
			name:  "file",
			stage: UploadStageFileAccepted,
			prior: startedUploadReceipt(archive),
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.UploadFile(ctx, startedUploadReceipt(archive), zipPath)
			},
		},
		{
			name:  "end",
			stage: UploadStageEndAccepted,
			prior: fileAcceptedUploadReceipt(archive),
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.EndUpload(ctx, fileAcceptedUploadReceipt(archive))
			},
		},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			attempts := 0
			client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
			client.MaxRetries = 8
			client.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				attempts++
				return nil, errors.New("synthetic upload transport failure")
			})}
			receipt, err := operation.invoke(context.Background(), client)
			requireUploadError(t, err, operation.stage, UploadOutcomeAmbiguous)
			if receipt != nil {
				t.Fatalf("ambiguous transport returned accepted receipt: %+v", receipt)
			}
			if attempts != 1 {
				t.Fatalf("transport attempts = %d, want exactly 1", attempts)
			}
		})
	}
}

// TestClientStartUploadRejectsUnverifiableAcceptedResponses verifies positive IDs and bounded decoding.
func TestClientStartUploadRejectsUnverifiableAcceptedResponses(t *testing.T) {
	oversized := append(encodedStartID(t, 42), bytes.Repeat([]byte(" "), int(maxUploadStartResponseSize))...)
	tests := []struct {
		name     string
		response []byte
	}{
		{name: "zero native job ID", response: encodedStartID(t, 0)},
		{name: "negative native job ID", response: encodedStartID(t, -1)},
		{name: "malformed JSON", response: []byte("not-json")},
		{name: "oversized response", response: oversized},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts++
				w.WriteHeader(http.StatusOK)
				if _, err := w.Write(test.response); err != nil {
					t.Errorf("write unverifiable response: %v", err)
				}
			}))
			defer srv.Close()

			zipPath := writeUploadFixture(t, "graph.zip", []byte("PK bounded response"))
			client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
			receipt, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
			requireUploadError(t, err, UploadStageStarted, UploadOutcomeAmbiguous)
			if receipt != nil {
				t.Fatalf("StartUpload() receipt = %+v, want nil", receipt)
			}
			if attempts != 1 {
				t.Fatalf("start attempts = %d, want exactly 1", attempts)
			}
		})
	}
}

// TestClientPhasedUploadRejectsInvalidReceiverUUID verifies every phase validates before mutation.
func TestClientPhasedUploadRejectsInvalidReceiverUUID(t *testing.T) {
	archive := []byte("PK UUID fixture")
	zipPath := writeUploadFixture(t, "graph.zip", archive)
	operations := []struct {
		name   string
		stage  UploadStage
		invoke func(context.Context, *Client) (*UploadReceipt, error)
	}{
		{
			name:  "start",
			stage: UploadStageStarted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				return client.StartUpload(ctx, "not-a-uuid", zipPath)
			},
		},
		{
			name:  "file",
			stage: UploadStageFileAccepted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				prior := startedUploadReceipt(archive)
				prior.ReceiverOperationID = "not-a-uuid"
				return client.UploadFile(ctx, prior, zipPath)
			},
		},
		{
			name:  "end",
			stage: UploadStageEndAccepted,
			invoke: func(ctx context.Context, client *Client) (*UploadReceipt, error) {
				prior := fileAcceptedUploadReceipt(archive)
				prior.ReceiverOperationID = "not-a-uuid"
				return client.EndUpload(ctx, prior)
			},
		},
	}

	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts++
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
			receipt, err := operation.invoke(context.Background(), client)
			requireUploadError(t, err, operation.stage, UploadOutcomeAmbiguous)
			if receipt != nil {
				t.Fatalf("phased upload receipt = %+v, want nil", receipt)
			}
			if attempts != 0 {
				t.Fatalf("mutation attempts = %d, want no request", attempts)
			}
		})
	}
}

// TestClientStartUploadHonorsCallerCancellation verifies phased calls never detach their context.
func TestClientStartUploadHonorsCallerCancellation(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	zipPath := writeUploadFixture(t, "graph.zip", []byte("PK cancellation fixture"))
	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	receipt, err := client.StartUpload(ctx, testReceiverOperationID, zipPath)
	requireUploadError(t, err, UploadStageStarted, UploadOutcomeAmbiguous)
	if receipt != nil {
		t.Fatalf("StartUpload() receipt = %+v, want nil", receipt)
	}
	if attempts != 0 {
		t.Fatalf("start attempts = %d, want no request after cancellation", attempts)
	}
}

// TestClientStartUploadDoesNotFollowMutationRedirect verifies redirect handling cannot replay POST.
func TestClientStartUploadDoesNotFollowMutationRedirect(t *testing.T) {
	redirectedAttempts := 0
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectedAttempts++
		w.WriteHeader(http.StatusCreated)
	}))
	defer redirectTarget.Close()

	originalAttempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originalAttempts++
		w.Header().Set("Location", redirectTarget.URL+uploadStartPath)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	zipPath := writeUploadFixture(t, "graph.zip", []byte("PK redirect fixture"))
	client := NewClient(srv.URL, &BearerAuth{Token: "test-token"})
	receipt, err := client.StartUpload(context.Background(), testReceiverOperationID, zipPath)
	requireUploadError(t, err, UploadStageStarted, UploadOutcomeAmbiguous)
	if receipt != nil {
		t.Fatalf("StartUpload() receipt = %+v, want nil", receipt)
	}
	if originalAttempts != 1 || redirectedAttempts != 0 {
		t.Fatalf(
			"redirect attempts = original %d redirected %d, want 1 and 0",
			originalAttempts,
			redirectedAttempts,
		)
	}
}

// TestValidReceiverOperationIDRequiresCanonicalLowercaseUUID covers every receiver-aware phase's shared admission rule.
func TestValidReceiverOperationIDRequiresCanonicalLowercaseUUID(t *testing.T) {
	if !validReceiverOperationID(testReceiverOperationID) {
		t.Fatalf("canonical receiver %q was rejected", testReceiverOperationID)
	}
	for _, receiver := range []string{"", "not-a-uuid", strings.ToUpper(testReceiverOperationID), "{" + testReceiverOperationID + "}"} {
		t.Run(receiver, func(t *testing.T) {
			if validReceiverOperationID(receiver) {
				t.Fatalf("non-canonical receiver %q was accepted", receiver)
			}
		})
	}
}
