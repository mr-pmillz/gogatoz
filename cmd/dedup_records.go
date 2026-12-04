package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Fixed parse limits bound every dedup/report action and each native dedup record.
const (
	maxBoundedInputBytes int64 = 64 << 20
	maxDedupRecordBytes        = 10 << 20
	maxDedupInputRecords       = 100_000
)

// boundedInputReader rejects the first byte beyond an action's whole-input budget.
type boundedInputReader struct {
	input     io.Reader
	remaining int64
	err       error
}

// newBoundedInput creates the canonical lookahead buffer over a fixed 64 MiB action.
func newBoundedInput(input io.Reader) *bufio.Reader {
	return bufio.NewReader(&boundedInputReader{
		input:     input,
		remaining: maxBoundedInputBytes,
	})
}

// Read preserves exact-boundary EOFs and fails before returning an over-limit byte.
func (r *boundedInputReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.remaining > 0 {
		if int64(len(p)) > r.remaining {
			p = p[:int(r.remaining)]
		}
		n, err := r.input.Read(p)
		r.remaining -= int64(n)
		return n, err
	}

	var probe [1]byte
	n, err := r.input.Read(probe[:])
	if n > 0 {
		r.err = fmt.Errorf("input exceeds %d bytes", maxBoundedInputBytes)
		return 0, r.err
	}
	return 0, err
}

// dedupSummary contains retained first-seen records and the native input counters.
type dedupSummary struct {
	records    []map[string]any
	total      int
	duplicates int
	skipped    int
}

// deduplicateInput reads one JSON array or JSONL stream, retaining first occurrences and bounded per-line input.
func deduplicateInput(input io.Reader) (dedupSummary, error) {
	var summary dedupSummary
	seen := map[int64]struct{}{}
	appendRecord := func(object map[string]any) {
		projectID, ok := extractProjectID(object)
		if !ok {
			summary.skipped++
			return
		}
		if _, duplicated := seen[projectID]; duplicated {
			summary.duplicates++
			return
		}
		seen[projectID] = struct{}{}
		summary.records = append(summary.records, object)
	}

	reader := newBoundedInput(input)
	isArray, err := readDedupJSONArray(reader, func(object map[string]any) {
		summary.total++
		appendRecord(object)
	})
	if err != nil {
		return summary, err
	}
	if isArray {
		return summary, nil
	}

	scanner := bufio.NewScanner(reader)
	// ScanLines needs up to two additional bytes for a CRLF terminator; the
	// explicit token check below applies the exact record-size contract.
	scanner.Buffer(make([]byte, 0, 64<<10), maxDedupRecordBytes+2)
	for scanner.Scan() {
		if len(scanner.Bytes()) > maxDedupRecordBytes {
			return summary, fmt.Errorf("dedup JSONL record exceeds %d bytes", maxDedupRecordBytes)
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if summary.total >= maxDedupInputRecords {
			return summary, fmt.Errorf("dedup input exceeds %d records", maxDedupInputRecords)
		}
		summary.total++
		decode := json.NewDecoder(strings.NewReader(line))
		decode.UseNumber()
		var object map[string]any
		if err := decode.Decode(&object); err != nil {
			summary.skipped++
			continue
		}
		var trailing json.RawMessage
		if err := decode.Decode(&trailing); err != io.EOF {
			summary.skipped++
			continue
		}
		appendRecord(object)
	}
	if err := scanner.Err(); err != nil {
		return summary, fmt.Errorf("read dedup JSONL with %d-byte record limit: %w", maxDedupRecordBytes, err)
	}
	return summary, nil
}
