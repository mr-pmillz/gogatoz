package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// readDedupJSONArray detects a JSON array and consumes its elements one at a time.
// Non-array input is rewound to its first non-whitespace byte for the JSONL reader.
func readDedupJSONArray(r *bufio.Reader, consume func(map[string]any)) (bool, error) {
	value, err := readDedupArrayNonWhitespace(r)
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if value != '[' {
		if err := r.UnreadByte(); err != nil {
			return false, fmt.Errorf("unread input: %w", err)
		}
		return false, nil
	}

	for count := 0; ; {
		value, err = readDedupArrayNonWhitespace(r)
		if err != nil {
			return true, fmt.Errorf("decode JSON array item: %w", err)
		}
		if value == ']' {
			if count == 0 {
				return true, checkDedupArrayTrailing(r)
			}
			return true, fmt.Errorf("decode JSON array item: trailing comma")
		}
		if count >= maxDedupInputRecords {
			return true, fmt.Errorf("dedup input exceeds %d records", maxDedupInputRecords)
		}

		raw, err := readDedupArrayRecord(r, value)
		if err != nil {
			return true, err
		}
		object, err := decodeDedupArrayRecord(raw)
		if err != nil {
			return true, fmt.Errorf("decode JSON array item: %w", err)
		}
		consume(object)
		count++

		value, err = readDedupArrayNonWhitespace(r)
		if err != nil {
			return true, fmt.Errorf("close JSON array: %w", err)
		}
		switch value {
		case ']':
			return true, checkDedupArrayTrailing(r)
		case ',':
			continue
		default:
			return true, fmt.Errorf("decode JSON array: expected comma or closing bracket")
		}
	}
}

// readDedupArrayNonWhitespace consumes JSON whitespace without adding decoder lookahead.
func readDedupArrayNonWhitespace(r *bufio.Reader) (byte, error) {
	for {
		value, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		if !isDedupJSONWhitespace(value) {
			return value, nil
		}
	}
}

// isDedupJSONWhitespace reports whether value is whitespace permitted by JSON.
func isDedupJSONWhitespace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == '\r'
}

// readDedupArrayRecord captures exactly one value while enforcing its byte bound as bytes arrive.
func readDedupArrayRecord(r *bufio.Reader, first byte) ([]byte, error) {
	raw, err := appendDedupArrayRecordByte(make([]byte, 0, 64), first)
	if err != nil {
		return nil, err
	}
	switch first {
	case '{', '[':
		return readDedupArrayContainer(r, raw)
	case '"':
		return readDedupArrayString(r, raw)
	default:
		return readDedupArrayScalar(r, raw)
	}
}

// appendDedupArrayRecordByte rejects the first byte beyond the per-record budget.
func appendDedupArrayRecordByte(raw []byte, value byte) ([]byte, error) {
	if len(raw) >= maxDedupRecordBytes {
		return nil, fmt.Errorf("dedup array record exceeds %d bytes", maxDedupRecordBytes)
	}
	return append(raw, value), nil
}

// readDedupArrayContainer reads through a balanced outer object or array, ignoring delimiters in strings.
func readDedupArrayContainer(r *bufio.Reader, raw []byte) ([]byte, error) {
	depth := 1
	inString := false
	escaped := false
	for {
		value, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		raw, err = appendDedupArrayRecordByte(raw, value)
		if err != nil {
			return nil, err
		}

		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch value {
			case '\\':
				escaped = true
			case '"':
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
			if depth == 0 {
				return raw, nil
			}
		}
	}
}

// readDedupArrayString reads through an unescaped closing quote under the record byte budget.
func readDedupArrayString(r *bufio.Reader, raw []byte) ([]byte, error) {
	escaped := false
	for {
		value, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		raw, err = appendDedupArrayRecordByte(raw, value)
		if err != nil {
			return nil, err
		}
		if escaped {
			escaped = false
			continue
		}
		if value == '\\' {
			escaped = true
			continue
		}
		if value == '"' {
			return raw, nil
		}
	}
}

// readDedupArrayScalar leaves the array delimiter or whitespace buffered for the framing parser.
func readDedupArrayScalar(r *bufio.Reader, raw []byte) ([]byte, error) {
	for {
		value, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			return raw, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode JSON array item: %w", err)
		}
		if value == ',' || value == ']' || isDedupJSONWhitespace(value) {
			if err := r.UnreadByte(); err != nil {
				return nil, fmt.Errorf("unread array delimiter: %w", err)
			}
			return raw, nil
		}
		raw, err = appendDedupArrayRecordByte(raw, value)
		if err != nil {
			return nil, err
		}
	}
}

// decodeDedupArrayRecord strictly decodes one object, retaining exact numbers and null semantics.
func decodeDedupArrayRecord(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("array record contains multiple JSON values")
		}
		return nil, err
	}
	return object, nil
}

// checkDedupArrayTrailing accepts only bounded trailing whitespace after the outer array.
func checkDedupArrayTrailing(r *bufio.Reader) error {
	for {
		value, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if isDedupJSONWhitespace(value) {
			continue
		}
		switch value {
		case '{', '[', '"', '-', 't', 'f', 'n', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			return fmt.Errorf("dedup input contains multiple JSON documents")
		default:
			return fmt.Errorf("dedup input has trailing content")
		}
	}
}
