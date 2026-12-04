package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/enumerate"
)

// writeReportInputFixture stores one bounded, synthetic report input for the loader.
func writeReportInputFixture(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadFromFileAcceptsSmallJSONArray verifies retained array and project semantics.
func TestLoadFromFileAcceptsSmallJSONArray(t *testing.T) {
	results, err := loadFromFile(writeReportInputFixture(t, `[{"project_id":17},{"project_id":9}]`))
	if err != nil || len(results) != 2 {
		t.Fatalf("small JSON array failed: %v (%d records)", err, len(results))
	}
	if results[0].ProjectID != 17 || results[1].ProjectID != 9 {
		t.Fatalf("project IDs changed: %+v", results)
	}
}

func TestLoadFromFileFinalJSONLWithoutNewline(t *testing.T) {
	for _, size := range []int{4095, 4096, 4097, 8192, maxEnumerateRecordBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			const prefix = `{"project_id":17,"error":"`
			const suffix = `"}`
			input := prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
			results, err := loadFromFile(writeReportInputFixture(t, input))
			if err != nil || len(results) != 1 || results[0].ProjectID != 17 {
				t.Fatalf("final record of %d bytes: got %d records, %v", size, len(results), err)
			}
		})
	}
}

// TestLoadFromFilePreservesArrayResultValues verifies raw records retain native
// integer and collection types, nested objects, and escaped structural bytes.
func TestLoadFromFilePreservesArrayResultValues(t *testing.T) {
	want := []enumerate.Result{
		{
			ProjectID:          9007199254740993,
			RunnersTotal:       7,
			RunnersOnline:      3,
			RunnerExecutors:    map[string]int{"shell": 2, "docker": 1},
			RunnerTagHits:      map[string]int{"privileged": 4},
			RunnerTagExecutors: map[string]map[string]int{"linux": {"shell": 2}},
			Error:              `escaped quote \" and slash \\ with ] and }`,
		},
	}
	input, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadFromFile(writeReportInputFixture(t, string(input)))
	if err != nil {
		t.Fatalf("rich JSON array failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rich array values changed:\ngot:  %#v\nwant: %#v", got, want)
	}
}

// TestLoadFromFileRejectsTrailingJSON verifies no second document is silently accepted.
func TestLoadFromFileRejectsTrailingJSON(t *testing.T) {
	if _, err := loadFromFile(writeReportInputFixture(t, `[] {"project_id":2}`)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}

// TestLoadFromFileRejectsTooManyRecords proves materialization is bounded.
func TestLoadFromFileRejectsTooManyRecords(t *testing.T) {
	input := "[" + strings.Repeat("{},", maxEnumerateInputRecords) + "{}]"
	if _, err := loadFromFile(writeReportInputFixture(t, input)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected record-limit failure, got %v", err)
	}
}

// TestLoadFromFileAllowsMaximumJSONLRecordsWithBlankLines verifies whitespace does not consume the record budget.
func TestLoadFromFileAllowsMaximumJSONLRecordsWithBlankLines(t *testing.T) {
	input := strings.Repeat("{}\n 	\n", maxEnumerateInputRecords) + "\r\n\n"
	results, err := loadFromFile(writeReportInputFixture(t, input))
	if err != nil {
		t.Fatalf("maximum records with blank lines failed: %v", err)
	}
	if len(results) != maxEnumerateInputRecords {
		t.Fatalf("loaded %d records, want %d", len(results), maxEnumerateInputRecords)
	}
}

// TestReadEnumerateJSONArrayRejectsOversizedRecord verifies report arrays apply
// the existing report JSONL 1 MiB per-record limit incrementally and safely.
func TestReadEnumerateJSONArrayRejectsOversizedRecord(t *testing.T) {
	const secret = "report-array-content-must-not-be-reflected"
	input := `[{"project_id":9007199254740993,"error":"` + secret + strings.Repeat("x", maxEnumerateRecordBytes) + `"}]`

	_, err := readEnumerateJSONArray(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "array record exceeds 1048576 bytes") {
		t.Fatalf("oversized report array record error = %v, want the declared 1 MiB limit", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("oversized report array error reflected record contents")
	}
}

// TestReadEnumerateJSONArrayAcceptsRecordsAtByteBoundary verifies separators and
// whitespace do not inflate native record sizes and the maximum int64 ID is exact.
func TestReadEnumerateJSONArrayAcceptsRecordsAtByteBoundary(t *testing.T) {
	const prefix = `{"project_id":9223372036854775807,"error":"`
	const suffix = `"}`
	record := prefix + strings.Repeat("x", maxEnumerateRecordBytes-len(prefix)-len(suffix)) + suffix
	input := "[" + record + ", \n	" + record + "]"

	results, err := readEnumerateJSONArray(strings.NewReader(input))
	if err != nil {
		t.Fatalf("exact report record boundary failed: %v", err)
	}
	if len(results) != 2 || results[0].ProjectID != int64(9223372036854775807) || results[1].ProjectID != int64(9223372036854775807) {
		t.Fatalf("exact-boundary project IDs changed or records lost: %d results", len(results))
	}
}

// TestReadEnumerateJSONArrayEnforcesWholeInputBytes verifies report arrays use
// the same 64 MiB action budget, including framing and decoder lookahead.
func TestReadEnumerateJSONArrayEnforcesWholeInputBytes(t *testing.T) {
	exact := io.MultiReader(
		strings.NewReader("["),
		&repeatedByteReader{value: ' ', remaining: maxBoundedInputBytes - 2},
		strings.NewReader("]"),
	)
	if _, err := readEnumerateJSONArray(exact); err != nil {
		t.Fatalf("exact report array byte boundary failed: %v", err)
	}

	over := io.MultiReader(
		strings.NewReader("["),
		&repeatedByteReader{value: ' ', remaining: maxBoundedInputBytes - 1},
		strings.NewReader("]"),
	)
	_, err := readEnumerateJSONArray(over)
	if err == nil || !strings.Contains(err.Error(), "67108864 bytes") {
		t.Fatalf("report array whole-input cap error = %v, want the declared 64 MiB limit", err)
	}
}

// reportCountingReader measures how much input a malformed record consumes.
type reportCountingReader struct {
	input io.Reader
	read  int64
}

// Read counts bytes consumed by the report loader's canonical reader.
func (r *reportCountingReader) Read(p []byte) (int, error) {
	n, err := r.input.Read(p)
	r.read += int64(n)
	return n, err
}

// TestReadEnumerateJSONArrayRejectsUnterminatedRecordAtLimit verifies a native
// record is rejected at 1 MiB instead of consuming the whole input allowance.
func TestReadEnumerateJSONArrayRejectsUnterminatedRecordAtLimit(t *testing.T) {
	input := io.MultiReader(
		strings.NewReader(`[{"error":"`),
		&repeatedByteReader{value: 'x', remaining: 3 * maxEnumerateRecordBytes},
	)
	reader := &reportCountingReader{input: input}
	_, err := readEnumerateJSONArray(reader)
	if err == nil || !strings.Contains(err.Error(), "array record exceeds 1048576 bytes") {
		t.Fatalf("unterminated record error = %v, want the declared 1 MiB limit", err)
	}
	if reader.read > maxEnumerateRecordBytes+8192 {
		t.Fatalf("unterminated record consumed %d bytes, want at most %d", reader.read, maxEnumerateRecordBytes+8192)
	}
	t.Logf("unterminated record rejected after %d input bytes", reader.read)
}

// reportBoundaryRecord creates one valid native record of exactly 1 MiB.
func reportBoundaryRecord(projectID int64) string {
	prefix := fmt.Sprintf(`{"project_id":%d,"error":"`, projectID)
	const suffix = `"}`
	return prefix + strings.Repeat("x", maxEnumerateRecordBytes-len(prefix)-len(suffix)) + suffix
}

// TestLoadFromFileUsesOneCumulativeBudget verifies format-detection whitespace,
// canonical prefixes, records, framing, and trailing whitespace share 64 MiB.
func TestLoadFromFileUsesOneCumulativeBudget(t *testing.T) {
	t.Run("array with leading whitespace", func(t *testing.T) {
		exact := strings.Repeat(" ", int(maxBoundedInputBytes-2)) + "[]"
		if _, err := loadFromFile(writeReportInputFixture(t, exact)); err != nil {
			t.Fatalf("exact cumulative array boundary failed: %v", err)
		}
		over := strings.Repeat(" ", int(maxBoundedInputBytes-1)) + "[]"
		if _, err := loadFromFile(writeReportInputFixture(t, over)); err == nil || !strings.Contains(err.Error(), "67108864 bytes") {
			t.Fatalf("over-budget array error = %v, want the declared 64 MiB limit", err)
		}
	})

	t.Run("JSONL with bounded trailing whitespace", func(t *testing.T) {
		const record = "{\"project_id\":17}\n"
		prefix := strings.Repeat(" ", int(maxBoundedInputBytes)-len(record)-1)
		exact := prefix + record + " "
		results, err := loadFromFile(writeReportInputFixture(t, exact))
		if err != nil || len(results) != 1 || results[0].ProjectID != 17 {
			t.Fatalf("exact cumulative JSONL boundary = %+v, %v", results, err)
		}
		over := exact + " "
		if _, err := loadFromFile(writeReportInputFixture(t, over)); err == nil || !strings.Contains(err.Error(), "67108864 bytes") {
			t.Fatalf("over-budget JSONL error = %v, want the declared 64 MiB limit", err)
		}
	})
}

// TestLoadFromFilePreservesLongWhitespacePrefix verifies lookahead neither drops
// the canonical first byte beyond bufio's buffer nor excludes prefix bytes.
func TestLoadFromFilePreservesLongWhitespacePrefix(t *testing.T) {
	input := strings.Repeat(" 	\r\n", 4096) + reportBoundaryRecord(9007199254740993) + "\r\n"
	results, err := loadFromFile(writeReportInputFixture(t, input))
	if err != nil || len(results) != 1 {
		t.Fatalf("long-prefix JSONL failed: %v (%d records)", err, len(results))
	}
	if results[0].ProjectID != 9007199254740993 || len(results[0].Error) == 0 {
		t.Fatalf("long-prefix record data changed: %+v", results[0])
	}
}

// TestLoadFromFileRejectsTooManyJSONLRecords verifies blank lines remain free
// but the first native record after 100,000 is rejected.
func TestLoadFromFileRejectsTooManyJSONLRecords(t *testing.T) {
	input := strings.Repeat("{}\n 	\n", maxEnumerateInputRecords) + "{\"project_id\":1}\n"
	if _, err := loadFromFile(writeReportInputFixture(t, input)); err == nil || !strings.Contains(err.Error(), "100000 records") {
		t.Fatalf("JSONL record cap error = %v, want the declared 100000-record limit", err)
	}
}

// TestLoadFromFileJSONLRecordByteBoundaries verifies CRLF framing is free while
// the first byte beyond the exact 1 MiB native record is rejected explicitly.
func TestLoadFromFileJSONLRecordByteBoundaries(t *testing.T) {
	exact := reportBoundaryRecord(17)
	results, err := loadFromFile(writeReportInputFixture(t, exact+"\r\n	\n"))
	if err != nil || len(results) != 1 || results[0].ProjectID != 17 {
		t.Fatalf("exact JSONL record boundary = %+v, %v", results, err)
	}

	oversized := exact[:len(exact)-2] + "x" + exact[len(exact)-2:]
	if _, err := loadFromFile(writeReportInputFixture(t, oversized)); err == nil || !strings.Contains(err.Error(), "JSONL record exceeds 1048576 bytes") {
		t.Fatalf("oversized JSONL record error = %v, want the declared 1 MiB limit", err)
	}
}

// TestLoadFromFileRejectsPartialAndMalformedArrays verifies no malformed or
// truncated array can be returned as a successful partial result set.
func TestLoadFromFileRejectsPartialAndMalformedArrays(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
	}{
		{name: "partial record", input: `[{"project_id":1`},
		{name: "partial array", input: `[{"project_id":1}`},
		{name: "trailing comma", input: `[{"project_id":1},]`},
		{name: "missing comma", input: `[{"project_id":1} {"project_id":2}]`},
		{name: "unterminated string", input: `[{"error":"unterminated}]`},
		{name: "trailing garbage", input: `[{"project_id":1}] garbage`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := loadFromFile(writeReportInputFixture(t, test.input)); err == nil {
				t.Fatalf("malformed array %q was accepted", test.input)
			}
		})
	}
}
