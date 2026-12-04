package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// TestPivotExternalURLFilePreservesURLWithoutLogging verifies private-file callback
// URLs retain their exact opaque userinfo and are never emitted to the logger.
func TestPivotExternalURLFilePreservesURLWithoutLogging(t *testing.T) {
	if pivotCmd.Flags().Lookup("external-url-file") == nil {
		t.Fatal("pivot command has no --external-url-file flag")
	}

	const callbackURL = "https://synthetic-callback:***@example.invalid:9443/hook?execution=synthetic" //nolint:gosec // Synthetic private-file fixture; no real credential is used.
	path := writeCredentialFixture(t, "external.url", callbackURL+"\n", 0o600)

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	got, err := resolvePivotExternalURL(path, "", false)
	if err != nil {
		t.Fatalf("resolvePivotExternalURL() error = %v", err)
	}
	if got != callbackURL {
		t.Errorf("resolvePivotExternalURL() = %q, want exact file contents %q", got, callbackURL)
	}
	if strings.Contains(logs.String(), callbackURL) {
		t.Errorf("log output contains callback URL: %q", logs.String())
	}
}

// TestResolvePivotExternalURLInputs verifies legacy direct URLs, file failures,
// ambiguous input rejection, and the dry-run exemption.
func TestResolvePivotExternalURLInputs(t *testing.T) {
	const directURL = "https://legacy-direct@example.invalid:9443/callback"
	validPath := writeCredentialFixture(t, "valid-external.url", "https://file@example.invalid/callback\n", 0o400)
	emptyPath := writeCredentialFixture(t, "empty-external.url", "", 0o600)
	newlineOnlyPath := writeCredentialFixture(t, "newline-external.url", "\n", 0o600)

	tests := []struct {
		name    string
		path    string
		direct  string
		dryRun  bool
		want    string
		wantErr string
	}{
		{name: "legacy direct URL unchanged", direct: directURL, want: directURL},
		{name: "direct and file rejected", path: validPath, direct: directURL, wantErr: "cannot be combined"},
		{name: "missing file rejected without override", path: filepath.Join(t.TempDir(), "missing.url"), wantErr: "inspect --external-url-file"},
		{name: "empty file rejected without override", path: emptyPath, wantErr: "must contain between 1 and"},
		{name: "newline only file rejected without override", path: newlineOnlyPath, wantErr: "one non-empty credential value"},
		{name: "dry run needs neither URL form", dryRun: true},
		{name: "non dry run requires a URL", wantErr: "--external-url is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolvePivotExternalURL(tt.path, tt.direct, tt.dryRun)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("resolvePivotExternalURL() unexpected error = %v", err)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("resolvePivotExternalURL() error = %v, want substring %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), tt.direct) && tt.direct != "" {
					t.Errorf("error contains direct callback URL: %v", err)
				}
			}
			if got != tt.want {
				t.Errorf("resolvePivotExternalURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPivotCommandDryRunCompatibility verifies that omitting both URL flags
// retains the existing JSON payload shape and performs no repository writes.
func TestPivotCommandDryRunCompatibility(t *testing.T) {
	var (
		mu        sync.Mutex
		mutations []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mu.Lock()
			mutations = append(mutations, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/v4/projects/1" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                  1,
			"path_with_namespace": "org/dry-run",
			"web_url":             "https://gitlab.invalid/org/dry-run",
			"default_branch":      "",
			"visibility":          "private",
		})
	}))
	defer server.Close()

	oldTargets, oldGroups := pivotTargets, pivotGroups
	oldExternalURL, oldExternalURLFile := pivotExternalURL, pivotExternalURLFile
	oldDryRun, oldMaxDepth, oldTimeout := pivotDryRun, pivotMaxDepth, pivotTimeout
	oldMaxTargets, oldMaxCreds, oldConcurrency := pivotMaxTargets, pivotMaxCreds, pivotConcurrency
	oldAttackDelay, oldReceiveTimeout := pivotAttackDelay, pivotReceiveTimeout
	oldRSAKeyPath, oldTLSCert, oldTLSKey := pivotRSAKeyPath, pivotTLSCert, pivotTLSKey
	oldFollowIncl, oldFetchRunners, oldCleanup := pivotFollowIncl, pivotFetchRunners, pivotCleanup
	oldGitLabURL, oldToken, oldOutputJSON, oldCLIStore := gitlabURL, token, outputJSON, cliStore
	t.Cleanup(func() {
		pivotTargets, pivotGroups = oldTargets, oldGroups
		pivotExternalURL, pivotExternalURLFile = oldExternalURL, oldExternalURLFile
		pivotDryRun, pivotMaxDepth, pivotTimeout = oldDryRun, oldMaxDepth, oldTimeout
		pivotMaxTargets, pivotMaxCreds, pivotConcurrency = oldMaxTargets, oldMaxCreds, oldConcurrency
		pivotAttackDelay, pivotReceiveTimeout = oldAttackDelay, oldReceiveTimeout
		pivotRSAKeyPath, pivotTLSCert, pivotTLSKey = oldRSAKeyPath, oldTLSCert, oldTLSKey
		pivotFollowIncl, pivotFetchRunners, pivotCleanup = oldFollowIncl, oldFetchRunners, oldCleanup
		gitlabURL, token, outputJSON, cliStore = oldGitLabURL, oldToken, oldOutputJSON, oldCLIStore
	})

	pivotTargets, pivotGroups = []string{"1"}, nil
	pivotExternalURL, pivotExternalURLFile = "", ""
	pivotDryRun, pivotMaxDepth, pivotTimeout = true, 1, "5s"
	pivotMaxTargets, pivotMaxCreds, pivotConcurrency = 50, 20, 1
	pivotAttackDelay, pivotReceiveTimeout = "", ""
	pivotRSAKeyPath, pivotTLSCert, pivotTLSKey = "", "", ""
	pivotFollowIncl, pivotFetchRunners, pivotCleanup = false, false, false
	gitlabURL, token, outputJSON, cliStore = server.URL, "synthetic-test-token", true, nil

	var output bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&output)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command.SetContext(ctx)
	if err := runPivot(command, nil); err != nil {
		t.Fatalf("runPivot() error = %v", err)
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(output.Bytes(), &payload); err != nil {
		t.Fatalf("dry-run output is not JSON: %v\noutput: %s", err, output.String())
	}
	expectedKeys := []string{
		"projects_enumerated", "projects_attacked", "credentials_found",
		"credentials_valid", "max_depth_reached", "duration_ms", "exploitable_targets",
	}
	if len(payload) != len(expectedKeys) {
		t.Errorf("dry-run payload has %d fields, want %d: %v", len(payload), len(expectedKeys), payload)
	}
	for _, key := range expectedKeys {
		if _, ok := payload[key]; !ok {
			t.Errorf("dry-run payload missing existing field %q", key)
		}
	}
	if _, ok := payload["external_url"]; ok {
		t.Error("dry-run payload unexpectedly exposes external_url")
	}

	var stats struct {
		ProjectsEnumerated int `json:"projects_enumerated"`
		ProjectsAttacked   int `json:"projects_attacked"`
	}
	if err := json.Unmarshal(output.Bytes(), &stats); err != nil {
		t.Fatalf("decode dry-run stats: %v", err)
	}
	if stats.ProjectsEnumerated != 1 || stats.ProjectsAttacked != 0 {
		t.Errorf("dry-run stats = enumerated %d, attacked %d; want 1, 0", stats.ProjectsEnumerated, stats.ProjectsAttacked)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(mutations) != 0 {
		t.Errorf("dry-run issued repository mutations: %v", mutations)
	}
}
