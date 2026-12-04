package bloodhound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxUploadZIPBytes          int64 = 256 << 20
	maxUploadStartResponseSize int64 = 64 << 10
)

// UploadStage identifies the last BloodHound upload mutation that was verifiably accepted.
type UploadStage string

const (
	// UploadStageStarted marks acceptance of the start request and its positive native job ID.
	UploadStageStarted UploadStage = "started"
	// UploadStageFileAccepted marks acceptance of the exact frozen ZIP request body.
	UploadStageFileAccepted UploadStage = "file-accepted"
	// UploadStageEndAccepted marks acceptance of the end request.
	UploadStageEndAccepted UploadStage = "end-accepted"
)

// UploadOutcome classifies whether a failed phased upload was definitely rejected or is ambiguous.
type UploadOutcome string

const (
	// UploadOutcomeDefinite means BloodHound returned a 4xx rejection for the mutation.
	UploadOutcomeDefinite UploadOutcome = "definite"
	// UploadOutcomeAmbiguous means transport, server, or response state prevents proving rejection.
	UploadOutcomeAmbiguous UploadOutcome = "ambiguous"
)

// UploadReceipt records only verifiable progress and immutable upload identity metadata.
type UploadReceipt struct {
	Destination         string      `json:"destination_sha256"`
	ReceiverOperationID string      `json:"receiver_operation_id"`
	NativeJobID         int64       `json:"native_job_id"`
	Stage               UploadStage `json:"stage"`
	ZipBytes            int64       `json:"zip_bytes"`
	ZipSHA256           string      `json:"zip_sha256"`
	HTTPStatus          int         `json:"http_status"`
}

// UploadError reports a bounded stage and outcome without exposing credentials or server payloads.
type UploadError struct {
	Stage   UploadStage
	Outcome UploadOutcome
}

// Error returns the fixed, sanitized description of a phased upload failure.
func (e *UploadError) Error() string {
	return fmt.Sprintf("bloodhound upload failed: stage=%s outcome=%s", e.Stage, e.Outcome)
}

// StartUpload freezes archive metadata and makes one unretried BloodHound start request.
// An ambiguous result must be reconciled by the caller rather than blindly replayed.
func (c *Client) StartUpload(
	ctx context.Context,
	receiverOperationID string,
	zipPath string,
) (*UploadReceipt, error) {
	destination := c.DestinationID()
	if !validReceiverOperationID(receiverOperationID) || destination == "" {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}

	archive, err := freezeUploadZIP(zipPath)
	if err != nil {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}
	digest := sha256.Sum256(archive)

	resp, err := c.doUploadAttempt(ctx, uploadStartPath, []byte("{}"), "application/json")
	if err != nil {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeDefinite)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}

	body, err := readUploadBounded(resp.Body, maxUploadStartResponseSize)
	if err != nil {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}
	var result startUploadResponse
	if err := json.Unmarshal(body, &result); err != nil || result.Data.ID <= 0 {
		return nil, newUploadError(UploadStageStarted, UploadOutcomeAmbiguous)
	}

	return &UploadReceipt{
		Destination:         destination,
		ReceiverOperationID: receiverOperationID,
		NativeJobID:         result.Data.ID,
		Stage:               UploadStageStarted,
		ZipBytes:            int64(len(archive)),
		ZipSHA256:           hex.EncodeToString(digest[:]),
		HTTPStatus:          resp.StatusCode,
	}, nil
}

// UploadFile validates an accepted start receipt and uploads the identical frozen ZIP exactly once.
// The prior receipt is never changed, including when the mutation outcome is ambiguous.
func (c *Client) UploadFile(
	ctx context.Context,
	prior *UploadReceipt,
	zipPath string,
) (*UploadReceipt, error) {
	if !validUploadReceipt(prior, UploadStageStarted) || prior.Destination == "" || prior.Destination != c.DestinationID() {
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeAmbiguous)
	}

	archive, err := freezeUploadZIP(zipPath)
	if err != nil {
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeAmbiguous)
	}
	digest := sha256.Sum256(archive)
	if int64(len(archive)) != prior.ZipBytes || hex.EncodeToString(digest[:]) != prior.ZipSHA256 {
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeAmbiguous)
	}

	jobID := fmt.Sprintf("%d", prior.NativeJobID)
	uploadPath := fmt.Sprintf(uploadFileFmt, jobID)
	contentType := "application/json"
	if strings.ToLower(filepath.Ext(zipPath)) == ".zip" {
		contentType = "application/zip"
	}
	resp, err := c.doUploadAttempt(ctx, uploadPath, archive, contentType)
	if err != nil {
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeAmbiguous)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeDefinite)
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent:
	default:
		return nil, newUploadError(UploadStageFileAccepted, UploadOutcomeAmbiguous)
	}

	next := *prior
	next.Stage = UploadStageFileAccepted
	next.HTTPStatus = resp.StatusCode
	return &next, nil
}

// EndUpload validates an accepted file receipt and makes one unretried BloodHound end request.
// An ambiguous result must be reconciled by the caller rather than blindly replayed.
func (c *Client) EndUpload(
	ctx context.Context,
	prior *UploadReceipt,
) (*UploadReceipt, error) {
	if !validUploadReceipt(prior, UploadStageFileAccepted) || prior.Destination == "" || prior.Destination != c.DestinationID() {
		return nil, newUploadError(UploadStageEndAccepted, UploadOutcomeAmbiguous)
	}

	jobID := fmt.Sprintf("%d", prior.NativeJobID)
	endPath := fmt.Sprintf(uploadEndFmt, jobID)
	resp, err := c.doUploadAttempt(ctx, endPath, []byte("{}"), "application/json")
	if err != nil {
		return nil, newUploadError(UploadStageEndAccepted, UploadOutcomeAmbiguous)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
		return nil, newUploadError(UploadStageEndAccepted, UploadOutcomeDefinite)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return nil, newUploadError(UploadStageEndAccepted, UploadOutcomeAmbiguous)
	}

	next := *prior
	next.Stage = UploadStageEndAccepted
	next.HTTPStatus = resp.StatusCode
	return &next, nil
}

// validUploadReceipt verifies the immutable metadata and exact predecessor required by a phase.
func validUploadReceipt(prior *UploadReceipt, requiredStage UploadStage) bool {
	if prior == nil || prior.Stage != requiredStage {
		return false
	}
	if !validReceiverOperationID(prior.ReceiverOperationID) || prior.NativeJobID <= 0 {
		return false
	}
	if prior.ZipBytes < 0 || prior.ZipBytes > maxUploadZIPBytes || len(prior.ZipSHA256) != sha256.Size*2 {
		return false
	}
	if prior.ZipSHA256 != strings.ToLower(prior.ZipSHA256) {
		return false
	}
	if _, err := hex.DecodeString(prior.ZipSHA256); err != nil {
		return false
	}

	switch requiredStage {
	case UploadStageStarted:
		return prior.HTTPStatus == http.StatusOK || prior.HTTPStatus == http.StatusCreated
	case UploadStageFileAccepted:
		return prior.HTTPStatus == http.StatusOK ||
			prior.HTTPStatus == http.StatusAccepted ||
			prior.HTTPStatus == http.StatusNoContent
	default:
		return false
	}
}

// newUploadError constructs the only error exposed by phased upload operations.
func newUploadError(stage UploadStage, outcome UploadOutcome) *UploadError {
	return &UploadError{Stage: stage, Outcome: outcome}
}

// validReceiverOperationID accepts only a nonempty canonical lowercase hyphenated UUID.
func validReceiverOperationID(receiverOperationID string) bool {
	if len(receiverOperationID) != 36 {
		return false
	}
	for index := range len(receiverOperationID) {
		character := receiverOperationID[index]
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return false
			}
		default:
			if !isUploadHexDigit(character) {
				return false
			}
		}
	}
	return true
}

// isUploadHexDigit reports whether character is an ASCII hexadecimal digit.
func isUploadHexDigit(character byte) bool {
	return character >= '0' && character <= '9' ||
		character >= 'a' && character <= 'f'
}

// freezeUploadZIP reads at most the archive limit and returns the exact bytes eligible for upload.
func freezeUploadZIP(zipPath string) ([]byte, error) {
	file, err := os.Open(zipPath) //nolint:gosec // The caller intentionally selects an exact local ZIP.
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if info.IsDir() || info.Size() < 0 || info.Size() > maxUploadZIPBytes {
		_ = file.Close()
		return nil, errors.New("invalid upload archive size")
	}

	archive, readErr := readUploadBounded(file, maxUploadZIPBytes)
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return archive, nil
}

// readUploadBounded reads one byte beyond limit only to detect oversized input.
func readUploadBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("upload input exceeds limit")
	}
	return data, nil
}

// doUploadAttempt signs and executes exactly one request, disabling redirect-based mutation replay.
func (c *Client) doUploadAttempt(
	ctx context.Context,
	path string,
	body []byte,
	contentType string,
) (*http.Response, error) {
	if c == nil || c.Auth == nil {
		return nil, errors.New("upload authentication is unavailable")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if err := c.Auth.Authenticate(req, body); err != nil {
		return nil, err
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	oneShotClient := *httpClient
	oneShotClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return oneShotClient.Do(req)
}
