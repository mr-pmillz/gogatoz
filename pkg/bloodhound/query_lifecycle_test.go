package bloodhound

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/store"
)

// lifecycleReceiptStore opens an isolated in-memory saved-query observation table.
func lifecycleReceiptStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

// lifecycleReceiver returns a canonical synthetic receiver UUID, not a credential.
func lifecycleReceiver() string { return "123e4567-e89b-42d3-a456-426614174000" }

func TestInstallSavedQueryRecoversAcceptedFirstCreate(t *testing.T) {
	db := &failingQueryOutcomeStore{Store: lifecycleReceiptStore(t), failOutcome: "created"}
	client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
	schemaFenceFixture(t, client, t.TempDir())
	var methods []string
	client.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		methods = append(methods, r.Method)
		if r.Method == http.MethodGet {
			return savedQueryFixtureResponse(http.StatusOK, `{"data":[]}`), nil
		}
		return savedQueryFixtureResponse(http.StatusCreated, `{"data":{"id":21}}`), nil
	})}
	query := SavedQuery{Name: "first query", Query: "RETURN 1"}
	if _, err := client.InstallSavedQuery(t.Context(), lifecycleReceiver(), db, query); err == nil {
		t.Fatal("expected final receipt write to fail")
	}
	db.failOutcome = ""
	got, err := client.InstallSavedQuery(t.Context(), lifecycleReceiver(), db, query)
	if err != nil || got == nil || got.NewQueryID == nil || *got.NewQueryID != 21 || fmt.Sprint(methods) != "[GET POST]" {
		t.Fatalf("recover first create: %+v, %v, requests %v", got, err, methods)
	}
	other := *client
	other.BaseURL += "/different-instance"
	if _, err := other.InstallSavedQuery(t.Context(), lifecycleReceiver(), db, query); err == nil || len(methods) != 2 {
		t.Fatal("query receipt crossed destinations")
	}
}

// Both callers observe the empty table and commit their pending rows before
// either is allowed to reserve the native deletion.
type simultaneousQueryIntents struct {
	*store.Store
	reads, writes sync.WaitGroup
	readers       atomic.Int32
	mu            sync.Mutex
}

func (s *simultaneousQueryIntents) GetBloodHoundQueryReceipt(ctx context.Context, receiver, name string) (*store.BloodHoundQueryReceipt, error) {
	s.mu.Lock()
	row, err := s.Store.GetBloodHoundQueryReceipt(ctx, receiver, name)
	s.mu.Unlock()
	if s.readers.Add(1) <= 2 {
		s.reads.Done()
		s.reads.Wait()
	}
	return row, err
}

func (s *simultaneousQueryIntents) AppendBloodHoundQueryReceipt(ctx context.Context, row store.BloodHoundQueryReceipt) error {
	s.mu.Lock()
	err := s.Store.AppendBloodHoundQueryReceipt(ctx, row)
	s.mu.Unlock()
	if row.Outcome == "pending" {
		s.writes.Done()
		s.writes.Wait()
	}
	return err
}

func TestInstallSavedQueryConcurrentIntentsSendOneDelete(t *testing.T) {
	receipts := &simultaneousQueryIntents{Store: lifecycleReceiptStore(t)}
	receipts.reads.Add(2)
	receipts.writes.Add(2)
	query := SavedQuery{Name: "shared name", Query: "RETURN 1"}
	client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
	schemaFenceFixture(t, client, t.TempDir())
	var deletes, creates atomic.Int32
	client.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return savedQueryFixtureResponse(200, `{"data":[{"id":17,"name":"shared name"}]}`), nil
		case http.MethodDelete:
			deletes.Add(1)
			return savedQueryFixtureResponse(204, ""), nil
		default:
			creates.Add(1)
			return savedQueryFixtureResponse(201, `{"data":{"id":21}}`), nil
		}
	})}
	var callers sync.WaitGroup
	for range 2 {
		callers.Go(func() { _, _ = client.InstallSavedQuery(t.Context(), lifecycleReceiver(), receipts, query) })
	}
	callers.Wait()
	got, err := client.InstallSavedQuery(t.Context(), lifecycleReceiver(), receipts, query)
	if err != nil || got == nil || got.Outcome != "created" || deletes.Load() != 1 || creates.Load() != 1 {
		t.Fatalf("result %+v, error %v, %d DELETE and %d POST", got, err, deletes.Load(), creates.Load())
	}
}

func TestLookupSavedQueryUsesFilterAndPagination(t *testing.T) {
	const name = "Fixture: A & B"
	for _, tc := range []struct {
		name             string
		later, duplicate bool
	}{
		{name: "exact filter"}, {name: "later page", later: true}, {name: "duplicate on later page", later: true, duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
			client.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				q := r.URL.Query()
				if r.Method != http.MethodGet || q.Get("limit") != "2" || q.Get("name") != "eq:"+name {
					t.Fatalf("unexpected lookup: %s %s", r.Method, r.URL)
				}
				if q.Get("skip") == "0" && tc.later {
					first := "unrelated"
					if tc.duplicate {
						first = name
					}
					return savedQueryFixtureResponse(200, fmt.Sprintf(`{"count":3,"data":[{"id":1,"name":%q},{"id":2,"name":"other"}]}`, first)), nil
				}
				if tc.later && q.Get("skip") != "2" {
					t.Fatal("incorrect page offset")
				}
				return savedQueryFixtureResponse(200, `{"data":[{"id":3,"name":"Fixture: A & B"}]}`), nil
			})}
			id, err := client.lookupSavedQueryID(t.Context(), name)
			if tc.duplicate {
				if err == nil {
					t.Fatal("ambiguous match accepted")
				}
			} else if err != nil || id == nil || *id != 3 {
				t.Fatalf("lookup = %v, %v", id, err)
			}
		})
	}
}

// TestInstallSavedQueryPreservesNativeIdentityAndNeverReplays tests accepted lookup, delete and create exactly once.
func TestInstallSavedQueryPreservesNativeIdentityAndNeverReplays(t *testing.T) {
	var requests []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/saved-queries":
			_, _ = fmt.Fprint(w, `{"data":[{"id":17,"name":"Synthetic query"}]}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/saved-queries/17":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/saved-queries":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": 19}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := &Client{BaseURL: server.URL, HTTPClient: server.Client(), Auth: &BearerAuth{Token: "fixture"}}
	schemaFenceFixture(t, client, t.TempDir())
	database := lifecycleReceiptStore(t)
	receiver := lifecycleReceiver()
	query := SavedQuery{Name: "Synthetic query", Query: "MATCH (n) RETURN n", Description: "fixture"}

	receipt, err := client.InstallSavedQuery(context.Background(), receiver, database, query)
	if err != nil {
		t.Fatalf("replace saved query: %v", err)
	}
	if receipt.Outcome != "created" || receipt.NewQueryID == nil || *receipt.NewQueryID != 19 || receipt.PreviousQueryID == nil || *receipt.PreviousQueryID != 17 || receipt.PreviousDeleteStatus == nil || *receipt.PreviousDeleteStatus != 204 {
		t.Fatalf("native receipt = %+v", receipt)
	}
	if len(requests) != 3 || requests[0] != "GET /api/v2/saved-queries" || requests[1] != "DELETE /api/v2/saved-queries/17" || requests[2] != "POST /api/v2/saved-queries" {
		t.Fatalf("unexpected request sequence: %v", requests)
	}
	if _, err = client.InstallSavedQuery(context.Background(), receiver, database, query); err != nil {
		t.Fatalf("repeat accepted receipt: %v", err)
	}
	if len(requests) != 3 {
		t.Fatalf("completion replayed HTTP requests: %v", requests)
	}
	changed := query
	changed.Query = "MATCH (changed) RETURN changed"
	if _, err = client.InstallSavedQuery(context.Background(), receiver, database, changed); err == nil {
		t.Fatal("changed body reused an immutable receiver")
	}
	if len(requests) != 3 {
		t.Fatalf("changed body was executed: %v", requests)
	}
}

// TestInstallSavedQueryResumesOnlyAcceptedDelete checks a rejected create never repeats after ambiguous approval.
func TestInstallSavedQueryResumesOnlyAcceptedDelete(t *testing.T) {
	database := lifecycleReceiptStore(t)
	receiver := lifecycleReceiver()
	query := SavedQuery{Name: "Resume query", Query: "MATCH (n)", Description: "fixture"}
	digest, _ := json.Marshal(query)
	oldID, deleteStatus := int64(17), 204
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/saved-queries" {
			t.Errorf("unexpected resumed request: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	client := &Client{BaseURL: server.URL, HTTPClient: server.Client(), Auth: &BearerAuth{Token: "fixture"}}
	schemaFenceFixture(t, client, t.TempDir())
	if err := database.AppendBloodHoundQueryReceipt(context.Background(), store.BloodHoundQueryReceipt{
		Destination: client.DestinationID(), ReceiverOperationID: receiver, QueryName: query.Name, QuerySHA256: fmt.Sprintf("%x", sha256.Sum256(digest)),
		PreviousQueryID: &oldID, PreviousDeleteStatus: &deleteStatus, Outcome: "deleted", HTTPStatus: deleteStatus,
	}); err != nil {
		t.Fatal(err)
	}
	result, err := client.InstallSavedQuery(context.Background(), receiver, database, query)
	if err == nil {
		t.Fatal("server-induced ambiguous outcome was accepted as success")
	}
	if result.Outcome != "uncertain" || result.PreviousDeleteStatus == nil || *result.PreviousDeleteStatus != deleteStatus {
		t.Fatalf("unexpected observation: %+v", result)
	}
	if calls != 1 {
		t.Fatalf("resumed at wrong phase: %d requests", calls)
	}
	if _, err = client.InstallSavedQuery(context.Background(), receiver, database, query); err == nil {
		t.Fatal("ambiguous mutation was replayed")
	}
	if calls != 1 {
		t.Fatalf("ambiguous mutation repeated create: %d calls", calls)
	}
}

// TestInstallSavedQueryStopsAfterLookupFailure verifies no LookupHTTPError leads to a blind create.
func TestInstallSavedQueryStopsAfterLookupFailure(t *testing.T) {
	database := lifecycleReceiptStore(t)
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet {
			t.Errorf("failed lookup led to %s", r.Method)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := &Client{BaseURL: server.URL, HTTPClient: server.Client(), Auth: &BearerAuth{Token: "fixture"}}
	schemaFenceFixture(t, client, t.TempDir())
	query := SavedQuery{Name: "Catalog unavailable", Query: "MATCH (n)"}
	if _, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("an ambiguous catalog allowed a query create")
	}
	if _, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("bad catalog response was replayed")
	}
	if calls != 2 {
		t.Fatalf("expected two read-only lookups, got %d", calls)
	}
}

// TestInstallSavedQueryRejectsInvalidReceiverBeforeAnyMutation requires a stable UUID for the guard.
func TestInstallSavedQueryRejectsInvalidReceiverBeforeAnyMutation(t *testing.T) {
	client := &Client{}
	if _, err := client.InstallSavedQuery(context.Background(), "not-a-uuid", lifecycleReceiptStore(t), SavedQuery{Name: "query"}); err == nil {
		t.Fatal("non-canonical receiver was accepted")
	}
}

// deleteOutcomeFixture describes one classified native DELETE and its expected durable observation.
type deleteOutcomeFixture struct {
	name       string
	status     int
	wantCreate bool
	outcome    UploadOutcome
	receipt    string
}

// TestInstallSavedQueryClassifiesDeleteOutcome verifies only accepted deletion goals permit the subsequent create.
func TestInstallSavedQueryClassifiesDeleteOutcome(t *testing.T) {
	tests := []deleteOutcomeFixture{
		{name: "2xx lower boundary accepted", status: http.StatusOK, wantCreate: true, receipt: "created"},
		{name: "2xx upper boundary accepted", status: 299, wantCreate: true, receipt: "created"},
		{name: "404 idempotent goal accepted", status: http.StatusNotFound, wantCreate: true, receipt: "created"},
		{name: "400 definite rejection", status: http.StatusBadRequest, outcome: UploadOutcomeDefinite, receipt: "rejected"},
		{name: "429 definite rejection", status: http.StatusTooManyRequests, outcome: UploadOutcomeDefinite, receipt: "rejected"},
		{name: "redirect ambiguous", status: http.StatusTemporaryRedirect, outcome: UploadOutcomeAmbiguous, receipt: "uncertain"},
		{name: "500 ambiguous", status: http.StatusInternalServerError, outcome: UploadOutcomeAmbiguous, receipt: "uncertain"},
		{name: "503 ambiguous", status: http.StatusServiceUnavailable, outcome: UploadOutcomeAmbiguous, receipt: "uncertain"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				switch r.Method {
				case http.MethodGet:
					_, _ = fmt.Fprint(w, `{"data":[{"id":17,"name":"Delete classification"}]}`)
				case http.MethodDelete:
					w.WriteHeader(test.status)
				case http.MethodPost:
					w.WriteHeader(http.StatusCreated)
					_, _ = fmt.Fprint(w, `{"data":{"id":19}}`)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()

			client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
			client.HTTPClient = server.Client()
			schemaFenceFixture(t, client, t.TempDir())
			database := lifecycleReceiptStore(t)
			query := SavedQuery{Name: "Delete classification", Query: "MATCH (n) RETURN n"}
			receipt, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query)
			assertSavedQueryDeleteOutcome(t, test, receipt, err)

			wantRequests := 3
			if !test.wantCreate {
				wantRequests = 2
			}
			if len(requests) != wantRequests {
				t.Fatalf("InstallSavedQuery() requests = %v, want %d requests", requests, wantRequests)
			}
			_, _ = client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query)
			if len(requests) != wantRequests {
				t.Fatalf("resumed InstallSavedQuery() replayed delete/create: %v", requests)
			}
		})
	}
}

// assertSavedQueryDeleteOutcome verifies the returned failure and native deletion receipt without changing their classifications.
func assertSavedQueryDeleteOutcome(t *testing.T, test deleteOutcomeFixture, receipt *store.BloodHoundQueryReceipt, err error) {
	t.Helper()
	if test.wantCreate {
		if err != nil {
			t.Fatalf("InstallSavedQuery() error = %v, want accepted delete and create", err)
		}
	} else {
		if err == nil {
			t.Fatal("InstallSavedQuery() error = nil, want classified delete failure")
		}
		var failure *SavedQueryFailure
		if !errors.As(err, &failure) || failure.Outcome != test.outcome {
			t.Fatalf("InstallSavedQuery() failure = %#v, want outcome %q", failure, test.outcome)
		}
	}
	if receipt == nil || receipt.Outcome != test.receipt {
		t.Fatalf("InstallSavedQuery() receipt = %+v, want outcome %q", receipt, test.receipt)
	}
	if receipt.PreviousDeleteStatus == nil || *receipt.PreviousDeleteStatus != test.status {
		t.Fatalf("InstallSavedQuery() delete status = %v, want %d", receipt.PreviousDeleteStatus, test.status)
	}
}

// savedQueryFixtureResponse builds one in-memory HTTP response for deterministic transport tests.
func savedQueryFixtureResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// TestInstallSavedQueryFencesTransportFailedDelete verifies an uncertain delete is durable and cannot be replayed.
func TestInstallSavedQueryFencesTransportFailedDelete(t *testing.T) {
	calls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			if request.Method != http.MethodGet {
				t.Errorf("first request = %s, want GET", request.Method)
			}
			return savedQueryFixtureResponse(http.StatusOK, `{"data":[{"id":17,"name":"Transport delete"}]}`), nil
		case 2:
			if request.Method != http.MethodDelete || request.URL.Path != "/api/v2/saved-queries/17" {
				t.Errorf("second request = %s %s, want exact native DELETE", request.Method, request.URL.Path)
			}
			return nil, errors.New("synthetic delete transport failure")
		default:
			return savedQueryFixtureResponse(http.StatusCreated, `{"data":{"id":19}}`), nil
		}
	})
	client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
	client.HTTPClient = &http.Client{Transport: transport}
	schemaFenceFixture(t, client, t.TempDir())
	database := lifecycleReceiptStore(t)
	query := SavedQuery{Name: "Transport delete", Query: "MATCH (n) RETURN n"}

	receipt, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query)
	if err == nil {
		t.Fatal("InstallSavedQuery() error = nil, want ambiguous transport failure")
	}
	var failure *SavedQueryFailure
	if !errors.As(err, &failure) || failure.Outcome != UploadOutcomeAmbiguous {
		t.Fatalf("InstallSavedQuery() failure = %#v, want ambiguous", failure)
	}
	if receipt == nil || receipt.Outcome != "uncertain" || receipt.PreviousQueryID == nil || *receipt.PreviousQueryID != 17 {
		t.Fatalf("InstallSavedQuery() transport receipt = %+v, want uncertain native delete", receipt)
	}
	if calls != 2 {
		t.Fatalf("InstallSavedQuery() requests = %d, want one lookup and one DELETE", calls)
	}
	if _, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("resumed ambiguous DELETE error = nil")
	}
	if calls != 2 {
		t.Fatalf("resumed ambiguous DELETE issued additional requests: %d", calls)
	}
}

// TestInstallSavedQueryDurablyFencesAmbiguousCreateAfterDelete verifies transport uncertainty is terminal for the immutable receiver.
func TestInstallSavedQueryDurablyFencesAmbiguousCreateAfterDelete(t *testing.T) {
	database := lifecycleReceiptStore(t)
	receiver := lifecycleReceiver()
	query := SavedQuery{Name: "Ambiguous create", Query: "MATCH (n) RETURN n"}
	encoded, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	oldID, deleteStatus := int64(17), http.StatusNoContent
	if err := database.AppendBloodHoundQueryReceipt(context.Background(), store.BloodHoundQueryReceipt{
		ReceiverOperationID:  receiver,
		Destination:          NewClient("https://bloodhound.invalid", nil).DestinationID(),
		QueryName:            query.Name,
		QuerySHA256:          fmt.Sprintf("%x", sha256.Sum256(encoded)),
		PreviousQueryID:      &oldID,
		PreviousDeleteStatus: &deleteStatus,
		Outcome:              "deleted",
		HTTPStatus:           deleteStatus,
	}); err != nil {
		t.Fatal(err)
	}

	calls := 0
	client := NewClient("https://bloodhound.invalid", &BearerAuth{Token: "fixture"})
	client.HTTPClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodPost || request.URL.Path != savedQueriesPath {
			t.Errorf("request = %s %s, want saved-query POST", request.Method, request.URL.Path)
		}
		return nil, errors.New("synthetic create transport failure")
	})}
	schemaFenceFixture(t, client, t.TempDir())

	receipt, err := client.InstallSavedQuery(context.Background(), receiver, database, query)
	if err == nil {
		t.Fatal("InstallSavedQuery() error = nil, want ambiguous create failure")
	}
	var failure *SavedQueryFailure
	if !errors.As(err, &failure) || failure.Outcome != UploadOutcomeAmbiguous {
		t.Fatalf("InstallSavedQuery() failure = %#v, want ambiguous", failure)
	}
	if receipt == nil || receipt.Outcome != "uncertain" || receipt.PreviousDeleteStatus == nil || *receipt.PreviousDeleteStatus != deleteStatus {
		t.Fatalf("InstallSavedQuery() receipt = %+v, want durable uncertain create after accepted delete", receipt)
	}
	stored, err := database.GetBloodHoundQueryReceipt(context.Background(), receiver, query.Name)
	if err != nil || stored == nil || stored.Outcome != "uncertain" {
		t.Fatalf("stored create receipt = %+v, %v; want uncertain", stored, err)
	}
	if calls != 1 {
		t.Fatalf("create attempts = %d, want exactly 1", calls)
	}
	if _, err := client.InstallSavedQuery(context.Background(), receiver, database, query); err == nil {
		t.Fatal("resumed ambiguous create error = nil")
	}
	if calls != 1 {
		t.Fatalf("resumed ambiguous create issued %d POST requests", calls)
	}
}

// failingQueryOutcomeStore simulates an outcome-commit failure while retaining earlier accepted evidence.
type failingQueryOutcomeStore struct {
	*store.Store
	failOutcome string
}

// AppendBloodHoundQueryReceipt fails only the selected outcome and delegates every other observation.
func (s *failingQueryOutcomeStore) AppendBloodHoundQueryReceipt(ctx context.Context, candidate store.BloodHoundQueryReceipt) error {
	if s.failOutcome != "" && candidate.Outcome == s.failOutcome {
		return errors.New("synthetic saved-query outcome persistence failure")
	}
	return s.Store.AppendBloodHoundQueryReceipt(ctx, candidate)
}

// TestInstallSavedQueryAcceptedCreateSurvivesOutcomePersistenceFailure proves the pre-POST fence can repair without replay.
func TestInstallSavedQueryAcceptedCreateSurvivesOutcomePersistenceFailure(t *testing.T) {
	database := &failingQueryOutcomeStore{Store: lifecycleReceiptStore(t), failOutcome: "created"}
	query := SavedQuery{Name: "Accepted create recovery", Query: "MATCH (n) RETURN n", Description: "do not persist this body"}
	requests := make([]string, 0, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodGet:
			_, _ = fmt.Fprint(w, `{"data":[{"id":17,"name":"Accepted create recovery"}]}`)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"data":{"id":19}}`)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, root)
	if _, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("accepted create with failed receipt persistence error = nil")
	}
	stored, err := database.GetBloodHoundQueryReceipt(context.Background(), lifecycleReceiver(), query.Name)
	if err != nil || stored == nil || stored.Outcome != "deleted" {
		t.Fatalf("accepted-delete evidence = %+v, %v", stored, err)
	}

	database.failOutcome = ""
	resumed := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	resumed.HTTPClient = server.Client()
	schemaFenceFixture(t, resumed, root)
	receipt, err := resumed.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query)
	if err != nil {
		t.Fatalf("recover accepted create: %v", err)
	}
	if receipt == nil || receipt.Outcome != "created" || len(requests) != 3 {
		t.Fatalf("recovery receipt = %+v, requests = %v; want accepted create without replay", receipt, requests)
	}
	var fences int
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		fences++
		contents, err := os.ReadFile(path) //nolint:gosec // test walks only its private temporary fixture root
		if err != nil {
			return err
		}
		document := string(contents)
		if strings.Contains(document, "do not persist this body") || strings.Contains(document, "MATCH (n) RETURN n") || strings.Contains(document, "fixture") {
			t.Fatalf("saved-query fence contains credentials or request body: %s", document)
		}
		phase := strings.TrimSuffix(entry.Name(), ".json")
		for _, required := range []string{`"query_name":"Accepted create recovery"`, `"phase":"` + phase + `"`, `"body_sha256"`} {
			if !strings.Contains(document, required) {
				t.Fatalf("saved-query fence lacks %s: %s", required, document)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect saved-query fences: %v", err)
	}
	if fences != 2 {
		t.Fatalf("saved-query fence documents = %d, want 2", fences)
	}
}

// TestInstallSavedQueryCancellationAfterAcceptedDeleteDoesNotReplayCreate verifies canceled outcome persistence remains fenced.
func TestInstallSavedQueryCancellationAfterAcceptedDeleteDoesNotReplayCreate(t *testing.T) {
	database := lifecycleReceiptStore(t)
	query := SavedQuery{Name: "Canceled create", Query: "MATCH (n) RETURN n"}
	ctx, cancel := context.WithCancel(context.Background())
	requests := make([]string, 0, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodGet:
			_, _ = fmt.Fprint(w, `{"data":[{"id":17,"name":"Canceled create"}]}`)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			cancel()
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, root)
	if _, err := client.InstallSavedQuery(ctx, lifecycleReceiver(), database, query); err == nil {
		t.Fatal("canceled create error = nil")
	}

	resumed := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	resumed.HTTPClient = server.Client()
	schemaFenceFixture(t, resumed, root)
	if _, err := resumed.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("resume after canceled create error = nil")
	}
	if len(requests) != 3 {
		t.Fatalf("requests after canceled create resume = %v, want one lookup, delete and POST", requests)
	}
}

// TestInstallSavedQueryUnavailableCreateFencePreventsPost verifies accepted-delete evidence never bypasses durable POST admission.
func TestInstallSavedQueryUnavailableCreateFencePreventsPost(t *testing.T) {
	database := lifecycleReceiptStore(t)
	query := SavedQuery{Name: "Unavailable create fence", Query: "MATCH (n) RETURN n"}
	encoded, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	oldID, deleteStatus := int64(17), http.StatusNoContent
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	if err := database.AppendBloodHoundQueryReceipt(context.Background(), store.BloodHoundQueryReceipt{
		ReceiverOperationID: lifecycleReceiver(), QueryName: query.Name, QuerySHA256: fmt.Sprintf("%x", sha256.Sum256(encoded)),
		Destination:     NewClient(server.URL, nil).DestinationID(),
		PreviousQueryID: &oldID, PreviousDeleteStatus: &deleteStatus, Outcome: "deleted", HTTPStatus: deleteStatus,
	}); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(root, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, root)
	if _, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query); err == nil {
		t.Fatal("saved-query create succeeded without writable durable fences")
	}
	if calls != 0 {
		t.Fatalf("unavailable create fence permitted %d HTTP calls", calls)
	}
}

// TestInstallSavedQueryRejectsDuplicateExactNamesBeforeDelete verifies no arbitrary native ID is selected for mutation.
func TestInstallSavedQueryRejectsDuplicateExactNamesBeforeDelete(t *testing.T) {
	database := lifecycleReceiptStore(t)
	query := SavedQuery{Name: "Duplicate native name", Query: "MATCH (n) RETURN n"}
	var requests []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, `{"data":[{"id":17,"name":"Duplicate native name"},{"id":18,"name":"Duplicate native name"}]}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := NewClient(server.URL, &BearerAuth{Token: "fixture"})
	client.HTTPClient = server.Client()
	schemaFenceFixture(t, client, t.TempDir())
	_, err := client.InstallSavedQuery(context.Background(), lifecycleReceiver(), database, query)
	var failure *SavedQueryFailure
	if !errors.As(err, &failure) || failure.Outcome != UploadOutcomeDefinite {
		t.Fatalf("duplicate-name failure = %#v, want definite rejection", failure)
	}
	if len(requests) != 1 || requests[0] != "GET /api/v2/saved-queries" {
		t.Fatalf("duplicate exact names reached mutation phases: %v", requests)
	}
}
