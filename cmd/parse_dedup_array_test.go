package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// dedupTestCommand runs dedup with deterministic streams and restores the CLI globals.
func dedupTestCommand(t *testing.T, input string) (string, string) {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "records.json")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	beforeInput, beforeOutput, beforeFormat := dedupInput, dedupOutput, dedupFormat
	t.Cleanup(func() { dedupInput, dedupOutput, dedupFormat = beforeInput, beforeOutput, beforeFormat })
	dedupInput, dedupOutput, dedupFormat = path, "", "jsonl"
	command := &cobra.Command{}
	var stdout, stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	if err := runDedup(command, nil); err != nil {
		t.Fatalf("runDedup: %v", err)
	}
	return stdout.String(), stderr.String()
}

// TestRunDedupAcceptsArrayAndPreservesLargeIDs verifies JSON arrays and large exact project IDs.
func TestRunDedupAcceptsArrayAndPreservesLargeIDs(t *testing.T) {
	output, diagnostics := dedupTestCommand(t, `[
		{"project_id":9007199254740993,"project":"first"},
		{"project_id":9007199254740993,"project":"duplicate"},
		{"id":2,"project":"second"}
	]`)
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 2 || strings.Count(output, "project_id") != 1 || !strings.Contains(output, "9007199254740993") || strings.Contains(output, "duplicate") || !strings.Contains(output, "first") {
		t.Fatalf("deduplicated array = %q; diagnostics = %q", output, diagnostics)
	}
}

// TestRunDedupJSONLPreservesLargeIDs verifies exact IDs in ordinary JSONL deduplication.
func TestRunDedupJSONLPreservesLargeIDs(t *testing.T) {
	output, diagnostics := dedupTestCommand(t, "{\"id\":9007199254740993,\"project\":\"first\"}\n{\"id\":9007199254740993,\"project\":\"duplicate\"}\n{\"id\":2,\"project\":\"second\"}\n")
	if !strings.Contains(output, "9007199254740993") || !strings.Contains(output, `"id":2`) {
		t.Fatalf("deduplicated JSONL = %q; diagnostics = %q", output, diagnostics)
	}
}

// TestDeduplicateInputCapsJSONArrayRecords verifies incremental array processing
// enforces the same 100,000-native-record cap without treating duplicates as free.
func TestDeduplicateInputCapsJSONArrayRecords(t *testing.T) {
	maximum := "[" + strings.Repeat(`{"id":1},`, maxDedupInputRecords-1) + `{"id":1}]`
	summary, err := deduplicateInput(strings.NewReader(maximum))
	if err != nil {
		t.Fatalf("maximum array count failed: %v", err)
	}
	if summary.total != maxDedupInputRecords || summary.duplicates != maxDedupInputRecords-1 || len(summary.records) != 1 {
		t.Fatalf("maximum array counters = total:%d duplicates:%d retained:%d",
			summary.total, summary.duplicates, len(summary.records))
	}

	tooMany := "[" + strings.Repeat(`{"id":1},`, maxDedupInputRecords) + `{"id":1}]`
	_, err = deduplicateInput(strings.NewReader(tooMany))
	if err == nil || !strings.Contains(err.Error(), "100000 records") {
		t.Fatalf("array record cap error = %v, want the declared 100000-record limit", err)
	}
}

// TestDeduplicateInputStopsOversizedUnterminatedArrayRecordsAtRecordLimit
// verifies malformed strings and objects hit the per-record bound before the
// much larger whole-action budget, including the bufio reader's bounded lookahead.
func TestDeduplicateInputStopsOversizedUnterminatedArrayRecordsAtRecordLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
		fill   byte
	}{
		{name: "unterminated string", prefix: `[{"id":1,"pad":"`, fill: 'x'},
		{name: "unterminated object", prefix: `[{"id":1`, fill: ' '},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tail := &repeatedByteReader{value: tc.fill, remaining: maxBoundedInputBytes}
			input := io.MultiReader(strings.NewReader(tc.prefix), tail)
			_, err := deduplicateInput(input)
			if err == nil || !strings.Contains(err.Error(), "array record exceeds 10485760 bytes") {
				t.Fatalf("unterminated oversized record error = %v, want the declared 10 MiB limit", err)
			}
			bytesRead := maxBoundedInputBytes - tail.remaining
			if bytesRead > int64(maxDedupRecordBytes)+(64<<10) {
				t.Fatalf("read %d tail bytes before rejecting the record, want at most the 10 MiB record plus bounded lookahead", bytesRead)
			}
		})
	}
}

// TestDeduplicateInputRejectsOversizedJSONArrayRecord verifies array elements have
// the same fixed 10 MiB record limit as JSONL and errors omit record contents.
func TestDeduplicateInputRejectsOversizedJSONArrayRecord(t *testing.T) {
	const marker = "array-record-must-not-be-reflected"
	input := `[{"id":1,"pad":"` + marker + strings.Repeat("x", maxDedupRecordBytes) + `"}]`
	_, err := deduplicateInput(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "array record exceeds 10485760 bytes") {
		t.Fatalf("oversized array record error = %v, want the declared 10 MiB limit", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("oversized array record error reflected record contents")
	}
}

// TestDeduplicateInputArrayUsesWholeInputByteBudget verifies decoder lookahead
// retains the one 64 MiB budget across array framing and internal whitespace.
func TestDeduplicateInputArrayUsesWholeInputByteBudget(t *testing.T) {
	exact := io.MultiReader(
		strings.NewReader("["),
		&repeatedByteReader{value: ' ', remaining: maxBoundedInputBytes - 2},
		strings.NewReader("]"),
	)
	if _, err := deduplicateInput(exact); err != nil {
		t.Fatalf("exact array byte boundary failed: %v", err)
	}

	over := io.MultiReader(
		strings.NewReader("["),
		&repeatedByteReader{value: ' ', remaining: maxBoundedInputBytes - 1},
		strings.NewReader("]"),
	)
	_, err := deduplicateInput(over)
	if err == nil || !strings.Contains(err.Error(), "67108864 bytes") {
		t.Fatalf("array whole-input cap error = %v, want the declared 64 MiB limit", err)
	}
}

// TestDeduplicateInputRejectsMalformedArraysAndTrailingContent verifies a valid
// prefix is never accepted when array framing or the single-document rule fails.
func TestDeduplicateInputRejectsMalformedArraysAndTrailingContent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "garbage after item", input: `[{"id":1} garbage]`},
		{name: "missing item separator", input: `[{"id":1} {"id":2}]`},
		{name: "trailing comma", input: `[{"id":1},]`},
		{name: "trailing JSON value", input: `[{"id":1}] {"id":2}`},
		{name: "trailing JSON array", input: `[{"id":1}][]`},
		{name: "trailing garbage", input: `[{"id":1}] garbage`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := deduplicateInput(strings.NewReader(tc.input)); err == nil {
				t.Fatal("deduplicateInput accepted malformed or trailing content")
			}
		})
	}
}

// TestDeduplicateInputPreservesNullBlankAndFirstSeenSemantics verifies null and
// blank records keep their existing counters while large-ID duplicates retain the first object.
func TestDeduplicateInputPreservesNullBlankAndFirstSeenSemantics(t *testing.T) {
	const first = `{"project_id":9007199254740993,"project":"first"}`
	const duplicate = `{"project_id":9007199254740993,"project":"duplicate"}`
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "JSON array", input: "[\nnull,\n" + first + ",\nnull,\n" + duplicate + "\n]"},
		{name: "JSONL", input: "\n \t\r\nnull\n" + first + "\n\nnull\n" + duplicate + "\n \t\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summary, err := deduplicateInput(strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("deduplicateInput: %v", err)
			}
			if summary.total != 4 || summary.skipped != 2 || summary.duplicates != 1 || len(summary.records) != 1 {
				t.Fatalf("counters = total:%d skipped:%d duplicates:%d retained:%d, want 4, 2, 1, 1",
					summary.total, summary.skipped, summary.duplicates, len(summary.records))
			}
			if summary.records[0]["project"] != "first" {
				t.Fatalf("retained project = %v, want exact first occurrence", summary.records[0]["project"])
			}
			number, ok := summary.records[0]["project_id"].(json.Number)
			if !ok || number.String() != "9007199254740993" {
				t.Fatalf("retained project ID = %v, want exact 9007199254740993", summary.records[0]["project_id"])
			}
		})
	}
}

// TestDeduplicateInputArrayLexicalBoundaries verifies strings and nested records
// cannot consume separators or lookahead belonging to subsequent array elements.
func TestDeduplicateInputArrayLexicalBoundaries(t *testing.T) {
	input := `[
		{"id":1,"pad":"quote: \"; slash: \\; brackets: [{"},
		{"id":2,"nested":{"pad":"braces: ]}"}},
		{"id":1,"project":"duplicate"},
		{"id":3}
	]`
	summary, err := deduplicateInput(strings.NewReader(input))
	if err != nil {
		t.Fatalf("deduplicateInput: %v", err)
	}
	if summary.total != 4 || summary.duplicates != 1 || len(summary.records) != 3 {
		t.Fatalf("counters = total:%d duplicates:%d retained:%d, want 4, 1, 3",
			summary.total, summary.duplicates, len(summary.records))
	}
	for i, wantID := range []int64{1, 2, 3} {
		projectID, ok := extractProjectID(summary.records[i])
		if !ok || projectID != wantID {
			t.Fatalf("retained record %d ID = %d (ok=%v), want %d", i, projectID, ok, wantID)
		}
	}
}

// TestDeduplicateInputPreservesMaximumSignedProjectID verifies deduplication uses
// exact int64 identity and first-occurrence retention through the upper boundary.
func TestDeduplicateInputPreservesMaximumSignedProjectID(t *testing.T) {
	input := `[
		{"project_id":9223372036854775807,"project":"maximum-first"},
		{"project_id":9223372036854775807,"project":"maximum-duplicate"},
		{"project_id":9007199254740993,"project":"above-float53-first"},
		{"project_id":9007199254740993,"project":"above-float53-duplicate"}
	]`
	summary, err := deduplicateInput(strings.NewReader(input))
	if err != nil {
		t.Fatalf("deduplicateInput: %v", err)
	}
	if summary.total != 4 || summary.duplicates != 2 || summary.skipped != 0 || len(summary.records) != 2 {
		t.Fatalf("counters = total:%d duplicates:%d skipped:%d retained:%d, want 4, 2, 0, 2",
			summary.total, summary.duplicates, summary.skipped, len(summary.records))
	}
	for i, want := range []string{"9223372036854775807", "9007199254740993"} {
		number, ok := summary.records[i]["project_id"].(json.Number)
		if !ok || number.String() != want {
			t.Fatalf("retained ID %d = %v, want exact %s", i, summary.records[i]["project_id"], want)
		}
	}
	if summary.records[0]["project"] != "maximum-first" || summary.records[1]["project"] != "above-float53-first" {
		t.Fatal("deduplication did not retain the exact first occurrences")
	}
}
