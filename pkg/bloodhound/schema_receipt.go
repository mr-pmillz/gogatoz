package bloodhound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
)

// SchemaReceipt records the native HTTP evidence for one schema mutation and its receiver UUID.
type SchemaReceipt struct {
	Destination         string `json:"destination_sha256"`
	ReceiverOperationID string `json:"receiver_operation_id"`
	Mode                string `json:"mode"`
	Stage               string `json:"stage"`
	HTTPStatus          int    `json:"http_status"`
	Source              string `json:"source"`
}

// UploadSchemaReceipt durably fences the exact schema body before one request, then preserves accepted or uncertain evidence.
func (c *Client) UploadSchemaReceipt(ctx context.Context, receiver string) (*SchemaReceipt, error) {
	destination := c.DestinationID()
	if ctx == nil || !validReceiverOperationID(receiver) || destination == "" || c.AttemptFences == nil {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	digest := sha256.Sum256(SchemaJSON)
	attempt := MutationAttempt{
		Destination:   destination,
		SchemaVersion: mutationAttemptVersion, ReceiverOperationID: receiver, Operation: mutationOperationSchema,
		Phase: "schema", BodySHA256: hex.EncodeToString(digest[:]), Outcome: mutationAttemptStarted,
	}
	prior, err := c.AttemptFences.ReserveMutationAttempt(ctx, attempt)
	if errors.Is(err, ErrMutationAttemptExists) {
		return schemaReceiptFromAttempt(attempt, prior)
	}
	if err != nil {
		return nil, errors.Join(&SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeAmbiguous}, fmt.Errorf("reserve schema mutation: %w", err))
	}

	response, err := c.doQueryAttempt(ctx, http.MethodPut, extensionsPath, SchemaJSON, "application/json")
	if err != nil {
		return nil, c.finishFailedSchemaAttempt(ctx, attempt, err)
	}
	defer response.Body.Close()
	attempt.HTTPStatus = response.StatusCode
	receipt := &SchemaReceipt{Destination: destination, ReceiverOperationID: receiver, Mode: mutationOperationSchema, Stage: "end-accepted", HTTPStatus: response.StatusCode}
	switch {
	case response.StatusCode == http.StatusNotFound:
		attempt.Outcome, attempt.Source, receipt.Source = mutationAttemptAccepted, "generic-graph", "generic-graph"
	case response.StatusCode == http.StatusOK || response.StatusCode == http.StatusCreated || response.StatusCode == http.StatusNoContent:
		attempt.Outcome, attempt.Source, receipt.Source = mutationAttemptAccepted, "cicd", "cicd"
	default:
		return nil, c.finishFailedSchemaAttempt(ctx, attempt, statusQueryFailure("schema", response.StatusCode))
	}
	if err := c.AttemptFences.CompleteMutationAttempt(context.WithoutCancel(ctx), attempt); err != nil {
		return nil, joinAttemptCompletion(&SavedQueryFailure{Stage: "schema", Outcome: UploadOutcomeAmbiguous, Status: response.StatusCode}, err)
	}
	return receipt, nil
}

// schemaReceiptFromAttempt returns only evidence consistent with the exact requested schema body and receiver.
func schemaReceiptFromAttempt(requested MutationAttempt, prior *MutationAttempt) (*SchemaReceipt, error) {
	if prior == nil || !sameMutationAttemptIdentity(requested, *prior) {
		return nil, &SavedQueryFailure{Stage: "admission", Outcome: UploadOutcomeDefinite}
	}
	switch prior.Outcome {
	case mutationAttemptAccepted:
		if prior.Source != "cicd" && prior.Source != "generic-graph" {
			return nil, &SavedQueryFailure{Stage: "schema", Outcome: UploadOutcomeAmbiguous, Status: prior.HTTPStatus}
		}
		return &SchemaReceipt{
			Destination:         prior.Destination,
			ReceiverOperationID: prior.ReceiverOperationID, Mode: mutationOperationSchema, Stage: "end-accepted",
			HTTPStatus: prior.HTTPStatus, Source: prior.Source,
		}, nil
	case mutationAttemptRejected:
		return nil, &SavedQueryFailure{Stage: "schema", Outcome: UploadOutcomeDefinite, Status: prior.HTTPStatus}
	default:
		return nil, &SavedQueryFailure{Stage: "schema", Outcome: UploadOutcomeAmbiguous, Status: prior.HTTPStatus}
	}
}

// finishFailedSchemaAttempt records terminal failure without weakening the already-durable exclusive reservation.
func (c *Client) finishFailedSchemaAttempt(ctx context.Context, attempt MutationAttempt, runErr error) error {
	var failure *SavedQueryFailure
	if !errors.As(runErr, &failure) {
		return runErr
	}
	attempt.Outcome = mutationAttemptUncertain
	if failure.Outcome == UploadOutcomeDefinite {
		attempt.Outcome = mutationAttemptRejected
	}
	attempt.HTTPStatus = failure.Status
	completionErr := c.AttemptFences.CompleteMutationAttempt(context.WithoutCancel(ctx), attempt)
	return joinAttemptCompletion(runErr, completionErr)
}

// joinAttemptCompletion retains the protocol classification while surfacing outcome-persistence failure.
func joinAttemptCompletion(runErr, completionErr error) error {
	if completionErr == nil {
		return runErr
	}
	return errors.Join(runErr, fmt.Errorf("record bloodhound mutation outcome: %w", completionErr))
}
