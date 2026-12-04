package bloodhound

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUploadSchemaReceiptPreservesGenericGraphFallback verifies an actual extensions-endpoint 404, not a guessed success.
func TestUploadSchemaReceiptPreservesGenericGraphFallback(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPut || r.URL.Path != "/api/v2/extensions" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	client := NewClient(server.URL, &BearerAuth{Token: "test"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, t.TempDir())
	receipt, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("schema fallback: %v", err)
	}
	if receipt.Mode != "bloodhound-schema" || receipt.Source != "generic-graph" || receipt.HTTPStatus != http.StatusNotFound || receipt.Stage != "end-accepted" {
		t.Fatalf("fallback receipt = %+v", receipt)
	}
	if calls != 1 {
		t.Fatalf("schema attempts = %d, want one", calls)
	}
}

// TestUploadSchemaReceiptDoesNotReplayAmbiguousResponse verifies one request after an upstream failure.
func TestUploadSchemaReceiptDoesNotReplayAmbiguousResponse(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := NewClient(server.URL, &BearerAuth{Token: "test"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, t.TempDir())
	_, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000")
	var failure *SavedQueryFailure
	if !errors.As(err, &failure) || failure.Outcome != UploadOutcomeAmbiguous || failure.Status != http.StatusServiceUnavailable {
		t.Fatalf("outcome = %#v, want uncertain 503", failure)
	}
	if calls != 1 {
		t.Fatalf("ambiguous schema replayed %d times", calls)
	}
}

// TestUploadSchemaReceiptDoesNotFollowRedirects verifies the schema mutation is not forwarded or reissued after redirect uncertainty.
func TestUploadSchemaReceiptDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected = true }))
	defer other.Close()
	originalCalls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originalCalls++
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	root := t.TempDir()
	for range 2 {
		client := NewClient(server.URL, &BearerAuth{Token: "test"})
		client.HTTPClient = server.Client()
		schemaFenceFixture(t, client, root)
		_, _ = client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000")
	}
	if redirected {
		t.Fatal("schema endpoint followed a mutation redirect")
	}
	if originalCalls != 1 {
		t.Fatalf("schema redirect was replayed %d times", originalCalls)
	}
}

// TestUploadSchemaReceiptRejectsInvalidReceiver validates receiver identity before sending a schema mutation.
func TestUploadSchemaReceiptRejectsInvalidReceiver(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	for _, receiver := range []string{"", "not-a-receiver", "123E4567-E89B-42D3-A456-426614174000", "{123e4567-e89b-42d3-a456-426614174000}"} {
		t.Run(receiver, func(t *testing.T) {
			client := NewClient(server.URL, &BearerAuth{Token: "test"})
			client.HTTPClient = server.Client()
			schemaFenceFixture(t, client, t.TempDir())
			if _, err := client.UploadSchemaReceipt(context.Background(), receiver); err == nil {
				t.Fatalf("invalid receiver operation UUID %q was accepted", receiver)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("invalid receiver reached upstream %d times", calls)
	}
}

// schemaFenceFixture binds a direct receiver-aware client to durable local attempt state.
func schemaFenceFixture(t *testing.T, client *Client, root string) {
	t.Helper()
	fences, err := NewFileAttemptFenceStore(root)
	if err != nil {
		t.Fatalf("create schema attempt fences: %v", err)
	}
	client.AttemptFences = fences
}

// TestUploadSchemaReceiptDurablyFencesBeforeAmbiguousAttempt verifies independent clients cannot replay one exact schema phase.
func TestUploadSchemaReceiptDurablyFencesBeforeAmbiguousAttempt(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	root := t.TempDir()
	for range 2 {
		client := NewClient(server.URL, &BearerAuth{Token: "fixture-credential"}) //nolint:gosec // Local httptest-only synthetic token, never a live provider credential.
		client.HTTPClient = server.Client()
		schemaFenceFixture(t, client, root)
		if _, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000"); err == nil {
			t.Fatal("ambiguous schema attempt error = nil")
		}
	}
	if calls != 1 {
		t.Fatalf("schema attempts across independent clients = %d, want 1", calls)
	}

	var fenceDocuments []string
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		contents, err := os.ReadFile(path) //nolint:gosec // test walks only its private temporary fixture root
		if err != nil {
			return err
		}
		fenceDocuments = append(fenceDocuments, string(contents))
		return nil
	}); err != nil {
		t.Fatalf("read schema attempt fences: %v", err)
	}
	if len(fenceDocuments) != 1 {
		t.Fatalf("schema fence documents = %d, want 1", len(fenceDocuments))
	}
	if strings.Contains(fenceDocuments[0], string(SchemaJSON)) || strings.Contains(fenceDocuments[0], "fixture-credential") {
		t.Fatal("schema fence contains a request body or credential")
	}
}

// TestUploadSchemaReceiptAcceptedFenceReturnsOriginalEvidence verifies an accepted direct call is idempotent without another request.
func TestUploadSchemaReceiptAcceptedFenceReturnsOriginalEvidence(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	root := t.TempDir()
	for range 2 {
		client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
		client.HTTPClient = server.Client()
		schemaFenceFixture(t, client, root)
		receipt, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000")
		if err != nil {
			t.Fatalf("accepted schema call: %v", err)
		}
		if receipt == nil || receipt.Source != "cicd" || receipt.HTTPStatus != http.StatusNoContent {
			t.Fatalf("schema receipt = %+v", receipt)
		}
	}
	if calls != 1 {
		t.Fatalf("accepted schema attempts = %d, want 1", calls)
	}
}

// TestUploadSchemaReceiptFencesCancellation verifies a canceled request cannot be issued again after restart.
func TestUploadSchemaReceiptFencesCancellation(t *testing.T) {
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	root := t.TempDir()
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, root)
	if _, err := client.UploadSchemaReceipt(ctx, "123e4567-e89b-42d3-a456-426614174000"); err == nil {
		t.Fatal("canceled schema attempt error = nil")
	}

	resumed := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	resumed.HTTPClient = server.Client()
	schemaFenceFixture(t, resumed, root)
	if _, err := resumed.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000"); err == nil {
		t.Fatal("canceled schema evidence allowed another attempt")
	}
	if calls != 1 {
		t.Fatalf("canceled schema attempts = %d, want 1", calls)
	}
}

// TestUploadSchemaReceiptFencesTransportFailure verifies transport ambiguity is terminal across independent clients.
func TestUploadSchemaReceiptFencesTransportFailure(t *testing.T) {
	calls := 0
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic schema transport failure")
	})
	root := t.TempDir()
	for range 2 {
		client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
		client.HTTPClient = &http.Client{Transport: transport}
		schemaFenceFixture(t, client, root)
		if _, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000"); err == nil {
			t.Fatal("schema transport failure error = nil")
		}
	}
	if calls != 1 {
		t.Fatalf("schema transport attempts = %d, want 1", calls)
	}
}

// TestUploadSchemaReceiptUnavailableFencePreventsHTTP verifies no request is allowed without a durable reservation.
func TestUploadSchemaReceiptUnavailableFencePreventsHTTP(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	root := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(root, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, root)
	if _, err := client.UploadSchemaReceipt(context.Background(), "123e4567-e89b-42d3-a456-426614174000"); err == nil {
		t.Fatal("schema call succeeded without writable durable fences")
	}
	if calls != 0 {
		t.Fatalf("unavailable fence permitted %d HTTP calls", calls)
	}
}
