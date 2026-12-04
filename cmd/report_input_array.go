package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/mr-pmillz/gogatoz/pkg/enumerate"
)

// Fixed report limits bound retained entries and native array/JSONL record extents.
const (
	maxEnumerateInputRecords = 100_000
	maxEnumerateRecordBytes  = 1 << 20
)

// detectEnumerateJSONArray consumes leading JSON whitespace once and leaves the
// first non-whitespace byte buffered for either the array or JSONL decoder.
func detectEnumerateJSONArray(r *bufio.Reader) (bool, error) {
	for {
		value, err := r.ReadByte()
		if err != nil {
			return false, err
		}
		if isEnumerateJSONWhitespace(value) {
			continue
		}
		if err := r.UnreadByte(); err != nil {
			return false, fmt.Errorf("unread input: %w", err)
		}
		return value == '[', nil
	}
}

// isEnumerateJSONWhitespace reports whether a byte is JSON structural whitespace.
func isEnumerateJSONWhitespace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == '\r'
}

// readEnumerateJSONArray decodes one independently bounded array incrementally.
func readEnumerateJSONArray(r io.Reader) ([]enumerate.Result, error) {
	reader := newBoundedInput(r)
	isArray, err := detectEnumerateJSONArray(reader)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if !isArray {
		return nil, fmt.Errorf("input is not a JSON array")
	}
	return decodeEnumerateJSONArray(reader)
}

// decodeEnumerateJSONArray decodes an array whose opening byte is buffered on
// the caller's canonical bounded reader, preserving its cumulative byte budget.
func decodeEnumerateJSONArray(reader *bufio.Reader) ([]enumerate.Result, error) {
	opening, err := reader.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("decode JSON array: %w", err)
	}
	if opening != '[' {
		return nil, fmt.Errorf("input is not a JSON array")
	}

	results := make([]enumerate.Result, 0)
	var raw json.RawMessage
	for {
		if err := skipEnumerateJSONWhitespace(reader); err != nil {
			return nil, fmt.Errorf("close JSON array: %w", err)
		}
		next, err := reader.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("close JSON array: %w", err)
		}
		if next == ']' {
			if len(results) == 0 {
				return finishEnumerateJSONArray(reader, results)
			}
			return nil, fmt.Errorf("decode JSON array item: trailing comma")
		}
		if len(results) >= maxEnumerateInputRecords {
			return nil, fmt.Errorf("enumerate input exceeds %d records", maxEnumerateInputRecords)
		}
		if err := reader.UnreadByte(); err != nil {
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		raw, err = readEnumerateArrayRecord(reader, raw[:0])
		if err != nil {
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		var result enumerate.Result
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		results = append(results, result)

		if err := skipEnumerateJSONWhitespace(reader); err != nil {
			return nil, fmt.Errorf("close JSON array: %w", err)
		}
		separator, err := reader.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("close JSON array: %w", err)
		}
		switch separator {
		case ']':
			return finishEnumerateJSONArray(reader, results)
		case ',':
			continue
		default:
			return nil, fmt.Errorf("decode JSON array: expected comma or closing bracket")
		}
	}
}

// skipEnumerateJSONWhitespace consumes inter-token whitespace and leaves the
// next canonical input byte buffered so no value prefix is consumed twice.
func skipEnumerateJSONWhitespace(reader *bufio.Reader) error {
	for {
		value, err := reader.ReadByte()
		if err != nil {
			return err
		}
		if isEnumerateJSONWhitespace(value) {
			continue
		}
		return reader.UnreadByte()
	}
}

// finishEnumerateJSONArray accepts only trailing JSON whitespace after the one
// allowed document and otherwise rejects trailing values or malformed content.
func finishEnumerateJSONArray(reader *bufio.Reader, results []enumerate.Result) ([]enumerate.Result, error) {
	for {
		value, err := reader.ReadByte()
		if err == io.EOF {
			return results, nil
		}
		if err != nil {
			return nil, fmt.Errorf("enumerate input has trailing content: %w", err)
		}
		if !isEnumerateJSONWhitespace(value) {
			return nil, fmt.Errorf("enumerate input contains trailing JSON")
		}
	}
}

// readEnumerateArrayRecord extracts exactly one raw JSON value and rejects its
// first byte beyond 1 MiB, including unterminated strings and composite values.
func readEnumerateArrayRecord(reader *bufio.Reader, raw json.RawMessage) (json.RawMessage, error) {
	appendByte := func(value byte) error {
		if len(raw) >= maxEnumerateRecordBytes {
			return fmt.Errorf("enumerate array record exceeds %d bytes", maxEnumerateRecordBytes)
		}
		raw = append(raw, value)
		return nil
	}
	first, err := reader.ReadByte()
	if err != nil {
		return nil, err
	}
	if err := appendByte(first); err != nil {
		return nil, err
	}

	switch first {
	case '{', '[':
		return readEnumerateCompositeRecord(reader, &raw, appendByte)
	case '"':
		return readEnumerateStringRecord(reader, &raw, appendByte)
	default:
		return readEnumerateScalarRecord(reader, &raw, appendByte)
	}
}

// readEnumerateCompositeRecord reads through the matching outer bracket while
// ignoring structural bytes inside strings and enforcing the raw-record bound.
func readEnumerateCompositeRecord(reader *bufio.Reader, raw *json.RawMessage, appendByte func(byte) error) (json.RawMessage, error) {
	depth := 1
	inString := false
	escaped := false
	for depth > 0 {
		value, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		if err := appendByte(value); err != nil {
			return nil, err
		}
		if inString {
			switch {
			case escaped:
				escaped = false
			case value == '\\':
				escaped = true
			case value == '"':
				inString = false
			}
			continue
		}
		switch value {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
	}
	return *raw, nil
}

// readEnumerateStringRecord reads one top-level JSON string with a fixed bound.
func readEnumerateStringRecord(reader *bufio.Reader, raw *json.RawMessage, appendByte func(byte) error) (json.RawMessage, error) {
	escaped := false
	for {
		value, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		if err := appendByte(value); err != nil {
			return nil, err
		}
		switch {
		case escaped:
			escaped = false
		case value == '\\':
			escaped = true
		case value == '"':
			return *raw, nil
		}
	}
}

// readEnumerateScalarRecord reads a number or literal up to its array delimiter,
// leaving that delimiter buffered for the enclosing array decoder.
func readEnumerateScalarRecord(reader *bufio.Reader, raw *json.RawMessage, appendByte func(byte) error) (json.RawMessage, error) {
	for {
		value, err := reader.ReadByte()
		if err == io.EOF {
			return *raw, nil
		}
		if err != nil {
			return nil, err
		}
		if isEnumerateJSONWhitespace(value) || value == ',' || value == ']' {
			if err := reader.UnreadByte(); err != nil {
				return nil, err
			}
			return *raw, nil
		}
		if err := appendByte(value); err != nil {
			return nil, err
		}
	}
}
