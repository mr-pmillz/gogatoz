package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// maxCredentialFileBytes bounds every private credential input file.
const maxCredentialFileBytes = 64 << 10

// resolveCredentialValue reads a credential from a caller-selected private file.
// A direct value remains supported for existing users, but combining both inputs
// is rejected so configuration cannot silently select different credentials.
func resolveCredentialValue(name, path, direct string) (string, error) {
	if path == "" {
		return direct, nil
	}
	if direct != "" {
		return "", fmt.Errorf("direct %s value and --%s-file cannot be combined", name, name)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect --%s-file: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("--%s-file must be a regular file with no group or other permissions", name)
	}
	file, err := os.Open(path) //nolint:gosec // the caller deliberately selects this file; it is validated and bounded here
	if err != nil {
		return "", fmt.Errorf("open --%s-file: %w", name, err)
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxCredentialFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read --%s-file: %w", name, err)
	}
	if len(contents) == 0 || len(contents) > maxCredentialFileBytes {
		return "", fmt.Errorf("--%s-file must contain between 1 and %d bytes", name, maxCredentialFileBytes)
	}
	value := strings.TrimRight(string(contents), "\r\n")
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("--%s-file must contain one non-empty credential value", name)
	}
	return value, nil
}
