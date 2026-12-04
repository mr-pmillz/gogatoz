package bloodhound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mr-pmillz/gogatoz/pkg/store"
)

const maxSavedQueryResponseBytes = 1 << 20

// SavedQueryReceiptStore persists receiver-specific saved-query observations.
type SavedQueryReceiptStore interface {
	GetBloodHoundQueryReceipt(ctx context.Context, receiver, name string) (*store.BloodHoundQueryReceipt, error)
	AppendBloodHoundQueryReceipt(ctx context.Context, candidate store.BloodHoundQueryReceipt) error
}

// SavedQueryFailure identifies the phase and certainty of a failed saved-query action without credentials or response payloads.
type SavedQueryFailure struct {
	Stage   string
	Outcome UploadOutcome
	Status  int
}

// Error describes only bounded protocol state, never a request body, authentication material or untrusted response body.
func (e *SavedQueryFailure) Error() string {
	return fmt.Sprintf("BloodHound saved-query %s outcome=%s http_status=%d", e.Stage, e.Outcome, e.Status)
}

// validatedSavedQueryBody preserves the exact bounded JSON digest input used by immutable saved-query admission.
func validatedSavedQueryBody(saved SavedQuery) ([]byte, error) {
	if strings.TrimSpace(saved.Name) == "" {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	body, err := json.Marshal(saved)
	if err != nil {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	if len(body) > maxSavedQueryResponseBytes {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	return body, nil
}

// recordSavedQueryLookupFailure records a failed lookup without claiming that the mutation never happened.
func (c *Client) recordSavedQueryLookupFailure(
	ctx context.Context, receiver string, saved SavedQuery, digest string, receiptStore SavedQueryReceiptStore, err error,
) (*store.BloodHoundQueryReceipt, error) {
	var failure *SavedQueryFailure
	if !errors.As(err, &failure) {
		return nil, err
	}
	record := store.BloodHoundQueryReceipt{
		ReceiverOperationID: receiver, QueryName: saved.Name, QuerySHA256: digest,
		HTTPStatus: failure.Status, Outcome: queryFailureOutcome(failure.Outcome),
	}
	if appendErr := receiptStore.AppendBloodHoundQueryReceipt(ctx, record); appendErr != nil {
		return nil, appendErr
	}
	return &record, err
}

// InstallSavedQuery replaces one exact query name without replaying previously accepted mutations.
// Its receiver UUID is stable CASM identity and is never used in the native query-ID paths.
func (c *Client) InstallSavedQuery(
	ctx context.Context,
	receiver string,
	receiptStore SavedQueryReceiptStore,
	saved SavedQuery,
) (*store.BloodHoundQueryReceipt, error) {
	if ctx == nil || c == nil || c.AttemptFences == nil || receiptStore == nil || !validReceiverOperationID(receiver) || receiver == "" {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	body, err := validatedSavedQueryBody(saved)
	if err != nil {
		return nil, err
	}
	if len(body) > maxSavedQueryResponseBytes {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	existing, err := receiptStore.GetBloodHoundQueryReceipt(ctx, receiver, saved.Name)
	if err != nil {
		return nil, fmt.Errorf("read saved-query receipt: %w", err)
	}
	if existing != nil {
		if existing.QuerySHA256 != digest {
			return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite, Status: existing.HTTPStatus}
		}
		return c.resumeSavedQuery(ctx, receiver, receiptStore, existing, body)
	}
	previousID, err := c.lookupSavedQueryID(ctx, saved.Name)
	if err != nil {
		return c.recordSavedQueryLookupFailure(ctx, receiver, saved, digest, receiptStore, err)
	}
	pending := store.BloodHoundQueryReceipt{
		ReceiverOperationID: receiver, QueryName: saved.Name, QuerySHA256: digest,
		PreviousQueryID: previousID, HTTPStatus: http.StatusOK, Outcome: "pending",
	}
	if err := receiptStore.AppendBloodHoundQueryReceipt(ctx, pending); err != nil {
		return nil, fmt.Errorf("stage saved-query intent: %w", err)
	}
	current := pending
	if previousID != nil {
		status, err := c.deleteSavedQuery(ctx, *previousID)
		if err != nil {
			var failure *SavedQueryFailure
			if !errors.As(err, &failure) {
				return nil, err
			}
			switch {
			case failure.Outcome == UploadOutcomeDefinite && failure.Status != http.StatusNotFound:
				current.Outcome, current.HTTPStatus = "rejected", failure.Status
			case failure.Outcome == UploadOutcomeDefinite && failure.Status == http.StatusNotFound:
				current.Outcome, current.PreviousDeleteStatus, current.HTTPStatus = "deleted", &failure.Status, failure.Status
			default:
				current.Outcome = "uncertain"
			}
			if failure.Status >= 100 && failure.Status <= 599 {
				current.PreviousDeleteStatus, current.HTTPStatus = &failure.Status, failure.Status
			}
			if err := receiptStore.AppendBloodHoundQueryReceipt(ctx, current); err != nil {
				return nil, err
			}
			return &current, err
		}
		current.Outcome, current.PreviousDeleteStatus, current.HTTPStatus = "deleted", &status, status
		if err := receiptStore.AppendBloodHoundQueryReceipt(ctx, current); err != nil {
			return nil, fmt.Errorf("record accepted query deletion: %w", err)
		}
	}
	return c.createSavedQuery(ctx, receiver, receiptStore, current, body)
}

// resumeSavedQuery applies the durable observation without replaying a pending or uncertain mutation.
func (c *Client) resumeSavedQuery(
	ctx context.Context,
	receiver string,
	receiptStore SavedQueryReceiptStore,
	existing *store.BloodHoundQueryReceipt,
	body []byte,
) (*store.BloodHoundQueryReceipt, error) {
	switch existing.Outcome {
	case "created":
		return existing, nil
	case "deleted":
		return c.createSavedQuery(ctx, receiver, receiptStore, *existing, body)
	case "pending":
		return existing, &SavedQueryFailure{Stage: "resume", Outcome: UploadOutcomeAmbiguous, Status: existing.HTTPStatus}
	case "rejected":
		return existing, &SavedQueryFailure{Stage: "resume", Outcome: UploadOutcomeDefinite, Status: existing.HTTPStatus}
	default:
		return existing, &SavedQueryFailure{Stage: "resume", Outcome: UploadOutcomeAmbiguous, Status: existing.HTTPStatus}
	}
}

// lookupSavedQueryID performs one bounded lookup and returns only an exact-name native numeric ID.
func (c *Client) lookupSavedQueryID(ctx context.Context, name string) (*int64, error) {
	response, err := c.doQueryAttempt(ctx, http.MethodGet, "/api/v2/saved-queries", nil, "application/json")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, statusQueryFailure("lookup", response.StatusCode)
	}
	var payload struct {
		Data []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxSavedQueryResponseBytes)).Decode(&payload); err != nil {
		return nil, &SavedQueryFailure{Stage: "lookup", Outcome: UploadOutcomeAmbiguous, Status: response.StatusCode}
	}
	var previousID *int64
	for _, item := range payload.Data {
		if item.Name != name {
			continue
		}
		if item.ID <= 0 {
			return nil, &SavedQueryFailure{Stage: "lookup", Outcome: UploadOutcomeAmbiguous, Status: response.StatusCode}
		}
		if previousID != nil {
			return nil, &SavedQueryFailure{Stage: "lookup", Outcome: UploadOutcomeDefinite, Status: response.StatusCode}
		}
		nativeID := item.ID
		previousID = &nativeID
	}
	return previousID, nil
}

// createSavedQuery durably reserves the exact receiver, name and body digest before its sole POST.
func (c *Client) createSavedQuery(ctx context.Context, receiver string, receiptStore SavedQueryReceiptStore, prior store.BloodHoundQueryReceipt, body []byte) (*store.BloodHoundQueryReceipt, error) {
	if c.AttemptFences == nil || prior.QuerySHA256 != fmt.Sprintf("%x", sha256.Sum256(body)) {
		return nil, &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeDefinite, Status: prior.HTTPStatus}
	}
	var createBody struct {
		Name        string `json:"name"`
		Query       string `json:"query"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &createBody); err != nil {
		return nil, &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeDefinite, Status: prior.HTTPStatus}
	}
	attempt := MutationAttempt{
		SchemaVersion: mutationAttemptVersion, ReceiverOperationID: receiver, Operation: mutationOperationSavedQuery,
		QueryName: prior.QueryName, Phase: "create", BodySHA256: prior.QuerySHA256, Outcome: mutationAttemptStarted,
	}
	fenced, err := c.AttemptFences.ReserveMutationAttempt(ctx, attempt)
	if errors.Is(err, ErrMutationAttemptExists) {
		return c.resumeFencedSavedQueryCreate(ctx, receiptStore, prior, attempt, fenced)
	}
	if err != nil {
		return nil, joinAttemptCompletion(&SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: prior.HTTPStatus}, err)
	}

	response, err := c.doQueryAttempt(ctx, http.MethodPost, savedQueriesPath, body, "application/json")
	if err != nil {
		return c.recordSavedQueryCreateOutcome(ctx, receiptStore, prior, attempt, nil, 0, err)
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status != http.StatusOK && status != http.StatusCreated {
		return c.recordSavedQueryCreateOutcome(ctx, receiptStore, prior, attempt, nil, status, statusQueryFailure("create", status))
	}
	var payload struct {
		Data struct {
			ID *int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxSavedQueryResponseBytes)).Decode(&payload); err != nil {
		return c.recordSavedQueryCreateOutcome(ctx, receiptStore, prior, attempt, nil, status, &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: status})
	}
	if payload.Data.ID != nil && *payload.Data.ID <= 0 {
		return c.recordSavedQueryCreateOutcome(ctx, receiptStore, prior, attempt, nil, status, &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: status})
	}
	return c.recordSavedQueryCreateOutcome(ctx, receiptStore, prior, attempt, payload.Data.ID, status, nil)
}

// resumeFencedSavedQueryCreate reconciles terminal durable evidence without issuing another POST.
func (c *Client) resumeFencedSavedQueryCreate(
	ctx context.Context,
	receiptStore SavedQueryReceiptStore,
	prior store.BloodHoundQueryReceipt,
	requested MutationAttempt,
	fenced *MutationAttempt,
) (*store.BloodHoundQueryReceipt, error) {
	if fenced == nil || !sameMutationAttemptIdentity(requested, *fenced) {
		return nil, &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeDefinite, Status: prior.HTTPStatus}
	}
	var protocolErr error
	switch fenced.Outcome {
	case mutationAttemptAccepted:
		return c.persistSavedQueryCreateReceipt(ctx, receiptStore, prior, *fenced, nil)
	case mutationAttemptRejected:
		protocolErr = &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeDefinite, Status: fenced.HTTPStatus}
	default:
		protocolErr = &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: fenced.HTTPStatus}
	}
	terminal := *fenced
	if terminal.Outcome == mutationAttemptStarted {
		terminal.Outcome = mutationAttemptUncertain
	}
	return c.persistSavedQueryCreateReceipt(ctx, receiptStore, prior, terminal, protocolErr)
}

// recordSavedQueryCreateOutcome completes the fence before publishing its matching receiver/type receipt.
func (c *Client) recordSavedQueryCreateOutcome(
	ctx context.Context,
	receiptStore SavedQueryReceiptStore,
	prior store.BloodHoundQueryReceipt,
	attempt MutationAttempt,
	nativeID *int64,
	status int,
	protocolErr error,
) (*store.BloodHoundQueryReceipt, error) {
	attempt.Outcome = mutationAttemptAccepted
	attempt.NativeQueryID = nativeID
	if protocolErr != nil {
		attempt.Outcome = mutationAttemptUncertain
		attempt.NativeQueryID = nil
		var failure *SavedQueryFailure
		if errors.As(protocolErr, &failure) && failure.Outcome == UploadOutcomeDefinite {
			attempt.Outcome = mutationAttemptRejected
		}
	}
	attempt.HTTPStatus = status
	completionErr := c.AttemptFences.CompleteMutationAttempt(context.WithoutCancel(ctx), attempt)
	return c.persistSavedQueryCreateReceipt(ctx, receiptStore, prior, attempt, protocolErr, completionErr)
}

// persistSavedQueryCreateReceipt publishes only bounded outcomes while preserving accepted-delete identity evidence.
func (c *Client) persistSavedQueryCreateReceipt(
	ctx context.Context,
	receiptStore SavedQueryReceiptStore,
	prior store.BloodHoundQueryReceipt,
	attempt MutationAttempt,
	protocolErr error,
	persistenceErrs ...error,
) (*store.BloodHoundQueryReceipt, error) {
	record := prior
	switch attempt.Outcome {
	case mutationAttemptAccepted:
		record.Outcome, record.NewQueryID = "created", attempt.NativeQueryID
	case mutationAttemptRejected:
		record.Outcome = "rejected"
	default:
		record.Outcome = "uncertain"
	}
	if attempt.HTTPStatus >= 100 && attempt.HTTPStatus <= 599 {
		record.HTTPStatus = attempt.HTTPStatus
	}
	if protocolErr == nil && record.Outcome != "created" {
		protocolErr = &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: attempt.HTTPStatus}
	}
	if protocolErr == nil && len(persistenceErrs) > 0 && errors.Join(persistenceErrs...) != nil {
		protocolErr = &SavedQueryFailure{Stage: "create", Outcome: UploadOutcomeAmbiguous, Status: attempt.HTTPStatus}
	}
	appendErr := receiptStore.AppendBloodHoundQueryReceipt(context.WithoutCancel(ctx), record)
	persistenceErrs = append(persistenceErrs, appendErr)
	return &record, joinSavedQueryCreateErrors(protocolErr, persistenceErrs...)
}

// joinSavedQueryCreateErrors combines protocol and persistence failures without exposing query bodies.
func joinSavedQueryCreateErrors(protocolErr error, persistenceErrs ...error) error {
	joined := []error{protocolErr}
	for _, err := range persistenceErrs {
		if err != nil {
			joined = append(joined, fmt.Errorf("record saved-query create outcome: %w", err))
		}
	}
	return errors.Join(joined...)
}

// deleteSavedQuery sends one DELETE to the exact prior numeric query ID, never the receiver UUID.
// Only a 2xx response or the deliberate 404 already-absent result accepts the deletion goal.
func (c *Client) deleteSavedQuery(ctx context.Context, previousID int64) (int, error) {
	if previousID <= 0 {
		return 0, &SavedQueryFailure{Stage: "delete", Outcome: UploadOutcomeDefinite}
	}
	response, err := c.doQueryAttempt(ctx, http.MethodDelete, "/api/v2/saved-queries/"+strconv.FormatInt(previousID, 10), nil, "application/json")
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxSavedQueryResponseBytes))
	_ = response.Body.Close()
	status := response.StatusCode
	if status >= http.StatusOK && status < http.StatusMultipleChoices || status == http.StatusNotFound {
		return status, nil
	}
	return status, statusQueryFailure("delete", status)
}

// doQueryAttempt makes exactly one authenticated HTTP request and deliberately does not follow redirects.
func (c *Client) doQueryAttempt(ctx context.Context, method, path string, body []byte, contentType string) (*http.Response, error) {
	if c == nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeAmbiguous}
	}
	endpoint := strings.TrimSuffix(c.BaseURL, "/") + path
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeDefinite}
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeDefinite}
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if c.Auth == nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeAmbiguous}
	}
	if err := c.Auth.Authenticate(request, body); err != nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeAmbiguous}
	}
	response, err := copyClient.Do(request)
	if err != nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeAmbiguous}
	}
	if response == nil {
		return nil, &SavedQueryFailure{Stage: "transport", Outcome: UploadOutcomeAmbiguous}
	}
	return response, nil
}

// statusQueryFailure maps a definite client status to a bounded classified protocol failure.
func statusQueryFailure(stage string, status int) error {
	outcome := UploadOutcomeAmbiguous
	if status >= 400 && status < 500 {
		outcome = UploadOutcomeDefinite
	}
	return &SavedQueryFailure{Stage: stage, Outcome: outcome, Status: status}
}

// queryFailureOutcome translates a client rejection to a durable observation class.
func queryFailureOutcome(outcome UploadOutcome) string {
	if outcome == UploadOutcomeDefinite {
		return "rejected"
	}
	return "uncertain"
}
