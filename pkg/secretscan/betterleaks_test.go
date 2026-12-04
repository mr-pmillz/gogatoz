package secretscan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	betterleaksClean   = `{"schema_version":"1","scan":{"state":"complete","source":{"type":"filesystem"},"num_findings":0}}`
	betterleaksFinding = `{"schema_version":"1","finding":{"rule_id":"fixture","description":"Test marker","location":{"path":"example.txt","start_line":2},"match":{"full":"private fixture","value":"private fixture","entropy":3.78,"context":"private context"}}}`
)

func installTestScanner(t *testing.T, dir, name, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestScannerSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	installTestScanner(t, dir, "gitleaks", "")
	if _, err := ParseScanners(""); err == nil || !strings.Contains(err.Error(), "betterleaks") {
		t.Fatalf("expected a missing Betterleaks error, got %v", err)
	}
	installTestScanner(t, dir, "betterleaks", "")
	installTestScanner(t, dir, "trufflehog", "")
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"", []string{"betterleaks"}},
		{"auto", []string{"betterleaks", "trufflehog", "gitleaks"}},
		{"gitleaks", []string{"gitleaks"}},
		{"trufflehog, Betterleaks", []string{"trufflehog", "betterleaks"}},
	} {
		scanners, err := ParseScanners(tc.input)
		if err != nil {
			t.Fatalf("ParseScanners(%q): %v", tc.input, err)
		}
		var names []string
		for _, scanner := range scanners {
			names = append(names, scanner.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("ParseScanners(%q) selected %v, want %v", tc.input, names, tc.want)
		}
	}
}

func TestBetterleaksReport(t *testing.T) {
	summary := strings.Replace(betterleaksClean, `"num_findings":0`, `"num_findings":1`, 1)
	completed := betterleaksFinding + "\n" + summary
	got, err := parseBetterleaksOutput(strings.NewReader(completed))
	want := SecretFinding{Scanner: "betterleaks", RuleID: "fixture", Description: "Test marker", File: "example.txt", Line: 2, Entropy: 3.78, Secret: "private fixture"}
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("finding = %+v, err = %v", got, err)
	}
	got, err = parseBetterleaksOutput(strings.NewReader(betterleaksClean))
	if err != nil || len(got) != 0 {
		t.Fatalf("clean scan = %+v, err = %v", got, err)
	}
	for name, report := range map[string]string{
		"missing report":      "",
		"missing summary":     betterleaksFinding,
		"incomplete":          strings.Replace(completed, `"complete"`, `"incomplete"`, 1),
		"incorrect source":    strings.Replace(completed, `"filesystem"`, `"git"`, 1),
		"count mismatch":      summary,
		"missing count":       strings.Replace(betterleaksClean, `,"num_findings":0`, "", 1),
		"extra record":        completed + "\n" + betterleaksFinding,
		"truncated record":    completed + "\n{",
		"unsupported version": strings.Replace(betterleaksClean, `"1"`, `"2"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseBetterleaksOutput(strings.NewReader(report)); err == nil || len(got) != 0 {
				t.Errorf("expected a failed scan, got %v, err = %v", got, err)
			}
		})
	}
}

func TestRunBetterleaks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fixture executable")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	installTestScanner(t, dir, "betterleaks", `#!/bin/sh
[ "$*" = "$EXPECT_ARGS" ] || exit 9
printf '%s\n' "$TEST_REPORT"
printf 'private diagnostic' >&2
exit "$TEST_STATUS"
`)
	t.Setenv("TEST_REPORT", betterleaksClean)
	t.Setenv("TEST_STATUS", "0")
	for _, tc := range []struct {
		name   string
		redact bool
	}{
		{name: "unredacted"},
		{name: "redacted", redact: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := "filesystem --validate=false --analyze=false --exit-code=0 --jsonl --output=-"
			if tc.redact {
				args += " --redact=100"
			}
			t.Setenv("EXPECT_ARGS", args+" -- -sample path")
			if got, err := runBetterleaks(t.Context(), "-sample path", ScanOptions{Redact: tc.redact}); err != nil || len(got) != 0 {
				t.Fatalf("clean scan = %v, err = %v", got, err)
			}
		})
	}
	t.Setenv("TEST_STATUS", "2")
	t.Setenv("EXPECT_ARGS", "filesystem --validate=false --analyze=false --exit-code=0 --jsonl --output=- -- -sample path")
	got, err := runBetterleaks(t.Context(), "-sample path", ScanOptions{})
	var exitErr *exec.ExitError
	if len(got) != 0 || !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatalf("scanner failure = %v, err = %v", got, err)
	}
}

func TestBetterleaksWorkingTree(t *testing.T) {
	if _, err := exec.LookPath("betterleaks"); err != nil {
		t.Skip("requires the Betterleaks v2 CLI")
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"example.txt", "skip.txt", ".git/metadata"} {
		if err := os.WriteFile(filepath.Join(repo, file), []byte("test\noffline_fixture_1234\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const policy = `prefilter = 'attributes["path"] endsWith "/skip.txt"'
[[rules]]
id = "fixture"
description = "Offline marker"
regex = "offline_fixture_[0-9]{4}"
`
	policyPath := filepath.Join(t.TempDir(), "scanner policy.toml")
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BETTERLEAKS_VALIDATE", "true")
	t.Setenv("BETTERLEAKS_ANALYZE", "true")
	for _, tc := range []struct{ name, file, inline string }{
		{"file", policyPath, "invalid TOML"},
		{"inline", "", policy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BETTERLEAKS_CONFIG", tc.file)
			t.Setenv("BETTERLEAKS_CONFIG_TOML", tc.inline)
			got, err := runBetterleaks(t.Context(), repo, ScanOptions{})
			if err != nil || len(got) != 1 {
				t.Fatalf("expected one working-tree finding, got %v, err = %v", got, err)
			}
			f := got[0]
			if f.RuleID != "fixture" || filepath.Base(f.File) != "example.txt" || f.Line != 2 || f.Secret != "offline_fixture_1234" {
				t.Errorf("unexpected finding: %+v", f)
			}
			redacted, err := runBetterleaks(t.Context(), repo, ScanOptions{Redact: true})
			if err != nil || len(redacted) != 1 || redacted[0].Secret != "REDACTED" {
				t.Errorf("redacted finding = %+v, err = %v", redacted, err)
			}
		})
	}
}
