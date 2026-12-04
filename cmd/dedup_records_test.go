package cmd

import (
	"io"
	"strings"
	"testing"
)

// repeatedByteReader produces a finite test stream without allocating its full size.
type repeatedByteReader struct {
	value     byte
	remaining int64
}

// Read emits the repeated byte and returns io.EOF after the declared size.
func (r *repeatedByteReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:int(r.remaining)]
	}
	for i := range p {
		p[i] = r.value
	}
	r.remaining -= int64(len(p))
	return len(p), nil
}

// dedupRecordOfSize returns one valid native record with exactly size bytes.
func dedupRecordOfSize(size int) string {
	const prefix = `{"id":9007199254740993,"pad":"`
	const suffix = `"}`
	return prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
}

// TestDeduplicateInputRejectsTrailingJSONLContent verifies decoder-based JSONL retains json.Unmarshal rejection and counters.
func TestDeduplicateInputRejectsTrailingJSONLContent(t *testing.T) {
	input := strings.Join([]string{
		`{"id":1,"project":"kept"}`,
		`{"id":2,"project":"garbage"} trailing`,
		`{"id":1,"project":"duplicate"}`,
		`{"id":3,"project":"second-document"} {"id":4}`,
		`{"id":5,"project":"also-kept"}`,
	}, "\n")

	summary, err := deduplicateInput(strings.NewReader(input))
	if err != nil {
		t.Fatalf("deduplicateInput: %v", err)
	}
	if summary.total != 5 || summary.duplicates != 1 || summary.skipped != 2 || len(summary.records) != 2 {
		t.Fatalf("counters = total:%d duplicates:%d skipped:%d retained:%d, want 5, 1, 2, 2",
			summary.total, summary.duplicates, summary.skipped, len(summary.records))
	}
	for i, wantID := range []int64{1, 5} {
		gotID, ok := extractProjectID(summary.records[i])
		if !ok || gotID != wantID {
			t.Fatalf("retained record %d ID = %d (ok=%v), want %d", i, gotID, ok, wantID)
		}
	}
}

// TestDeduplicateInputRejectsOversizedJSONLRecord verifies the fixed 10 MiB line
// limit rejects data without reflecting potentially sensitive record contents.
func TestDeduplicateInputRejectsOversizedJSONLRecord(t *testing.T) {
	const secret = "do-not-reflect-this-record-value"
	input := `{"id":1,"pad":"` + secret + strings.Repeat("x", maxDedupRecordBytes) + `"}`

	_, err := deduplicateInput(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "10485760") {
		t.Fatalf("oversized record error = %v, want the declared 10 MiB limit", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("oversized record error reflected record contents")
	}
}

// TestDeduplicateInputAcceptsRecordAtByteBoundary verifies both formats preserve
// a valid record whose encoded size is exactly the declared 10 MiB limit.
func TestDeduplicateInputAcceptsRecordAtByteBoundary(t *testing.T) {
	record := dedupRecordOfSize(maxDedupRecordBytes)
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "JSONL", input: record},
		{name: "array with duplicate at boundary", input: "[" + record + "," + record + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summary, err := deduplicateInput(strings.NewReader(tc.input))
			if err != nil || len(summary.records) != 1 {
				t.Fatalf("exact record boundary failed: retained=%d err=%v", len(summary.records), err)
			}
			projectID, ok := extractProjectID(summary.records[0])
			if !ok || projectID != int64(9007199254740993) {
				t.Fatalf("exact project ID = %d (ok=%v)", projectID, ok)
			}
		})
	}
}

// TestDeduplicateInputCapsNonBlankJSONLRecords verifies that the 100,000-record
// cap counts duplicates, excludes blank lines, and rejects the next record.
func TestDeduplicateInputCapsNonBlankJSONLRecords(t *testing.T) {
	const record = "{\"id\":9007199254740993}\n"
	maximum := strings.Repeat(" 	\r\n", 2) + strings.Repeat(record, maxDedupInputRecords)
	summary, err := deduplicateInput(strings.NewReader(maximum))
	if err != nil {
		t.Fatalf("maximum record count failed: %v", err)
	}
	if summary.total != maxDedupInputRecords || summary.duplicates != maxDedupInputRecords-1 || len(summary.records) != 1 {
		t.Fatalf("maximum counters = total:%d duplicates:%d retained:%d, want %d, %d, 1",
			summary.total, summary.duplicates, len(summary.records), maxDedupInputRecords, maxDedupInputRecords-1)
	}

	_, err = deduplicateInput(strings.NewReader(maximum + record))
	if err == nil || !strings.Contains(err.Error(), "100000 records") {
		t.Fatalf("record cap error = %v, want the declared 100000-record limit", err)
	}
}

// TestDeduplicateInputEnforcesWholeInputByteLimit verifies the 64 MiB action
// budget includes blank lookahead, accepts the boundary, and rejects one byte over.
func TestDeduplicateInputEnforcesWholeInputByteLimit(t *testing.T) {
	exact := &repeatedByteReader{value: '\n', remaining: maxBoundedInputBytes}
	summary, err := deduplicateInput(exact)
	if err != nil || summary.total != 0 {
		t.Fatalf("exact whole-input boundary failed: summary=%+v err=%v", summary, err)
	}

	over := &repeatedByteReader{value: '\n', remaining: maxBoundedInputBytes + 1}
	_, err = deduplicateInput(over)
	if err == nil || !strings.Contains(err.Error(), "67108864 bytes") {
		t.Fatalf("whole-input cap error = %v, want the declared 64 MiB limit", err)
	}
}
