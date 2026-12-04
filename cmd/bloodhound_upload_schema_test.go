package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/mr-pmillz/gogatoz/pkg/store"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const uploadProbeReceiver = "123e4567-e89b-42d3-a456-426614174000"

// bloodhoundUploadProbe records the externally observable phases and durable command state for an isolated upload run.
type bloodhoundUploadProbe struct {
	err         error
	dbPath      string
	schemaCalls int
	dataCalls   int
	stdout      string
	stderr      string
}

// runBloodhoundUploadProbe executes bhUpload against a synthetic HTTPS service with durable receipt storage.
func runBloodhoundUploadProbe(t *testing.T, schemaHandler http.HandlerFunc) bloodhoundUploadProbe {
	t.Helper()
	return runBloodhoundUploadProbeWithDefaultDB(t, schemaHandler, false)
}

// runBloodhoundDefaultDBUploadProbe exercises the omitted --db path through the resolved platform default.
func runBloodhoundDefaultDBUploadProbe(t *testing.T, schemaHandler http.HandlerFunc) bloodhoundUploadProbe {
	t.Helper()
	return runBloodhoundUploadProbeWithDefaultDB(t, schemaHandler, true)
}

// runBloodhoundUploadProbeWithDefaultDB executes one isolated upload with explicit or resolved-default database configuration.
func runBloodhoundUploadProbeWithDefaultDB(t *testing.T, schemaHandler http.HandlerFunc, useDefaultDB bool) bloodhoundUploadProbe {
	t.Helper()
	probe := bloodhoundUploadProbe{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/extensions" {
			probe.schemaCalls++
			schemaHandler(w, r)
			return
		}
		probe.dataCalls++
		switch r.URL.Path {
		case "/api/v2/file-upload/start":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":42}}`))
		case "/api/v2/file-upload/42":
			w.WriteHeader(http.StatusAccepted)
		case "/api/v2/file-upload/42/end":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected data path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	oldTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })

	probe.dbPath = filepath.Join(t.TempDir(), "results.db")
	if useDefaultDB {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		probe.dbPath = defaultDBPath()
		if err := os.MkdirAll(filepath.Dir(probe.dbPath), 0o700); err != nil {
			t.Fatalf("create default database directory: %v", err)
		}
	}
	database, err := store.Open(probe.dbPath)
	if err != nil {
		t.Fatalf("open probe store: %v", err)
	}
	oldStore := cliStore
	cliStore = database
	t.Cleanup(func() {
		cliStore = oldStore
		if err := database.Close(); err != nil {
			t.Errorf("close probe store: %v", err)
		}
	})

	oldDB := viper.GetString("db")
	oldResolvedDBPath := dbPath
	if useDefaultDB {
		viper.Set("db", "")
	} else {
		viper.Set("db", probe.dbPath)
	}
	dbPath = probe.dbPath
	t.Cleanup(func() {
		viper.Set("db", oldDB)
		dbPath = oldResolvedDBPath
	})
	oldURL, oldTokenID, oldTokenKey := bhURL, bhTokenID, bhTokenKey
	oldDirectID, oldDirectKey := viper.GetString("bh-token-id"), viper.GetString("bh-token-key")
	oldIDFile, oldKeyFile := viper.GetString("bh-token-id-file"), viper.GetString("bh-token-key-file")
	viper.Set("bh-token-id", "")
	viper.Set("bh-token-key", "")
	viper.Set("bh-token-id-file", writeCredentialFixture(t, "upload-probe-id", "probe-id\n", 0o600))
	viper.Set("bh-token-key-file", writeCredentialFixture(t, "upload-probe-key", "probe-key\n", 0o600))
	t.Cleanup(func() {
		viper.Set("bh-token-id", oldDirectID)
		viper.Set("bh-token-key", oldDirectKey)
		viper.Set("bh-token-id-file", oldIDFile)
		viper.Set("bh-token-key-file", oldKeyFile)
	})
	oldInput, oldSession, oldReceiver := bhUploadInput, bhUploadSession, bhReceiverOperationID
	t.Cleanup(func() {
		bhURL, bhTokenID, bhTokenKey = oldURL, oldTokenID, oldTokenKey
		bhUploadInput, bhUploadSession, bhReceiverOperationID = oldInput, oldSession, oldReceiver
	})
	bhURL, bhTokenID, bhTokenKey = server.URL, "probe", ""
	bhUploadSession, bhReceiverOperationID = 0, uploadProbeReceiver
	bhUploadInput = filepath.Join(t.TempDir(), "input.jsonl")
	if err := os.WriteFile(bhUploadInput, []byte("{}\n"), 0600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	command := &cobra.Command{}
	command.SetContext(context.Background())
	var stdout, stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	probe.err = bhUploadCmd.RunE(command, nil)
	probe.stdout, probe.stderr = stdout.String(), stderr.String()
	return probe
}

// TestBHUploadGuardedSchemaRejectionStopsDataUpload verifies refusals are fatal, classified, and evidenced without a data phase.
func TestBHUploadGuardedSchemaRejectionStopsDataUpload(t *testing.T) {
	probe := runBloodhoundUploadProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})
	var failure *bloodhound.SavedQueryFailure
	if !errors.As(probe.err, &failure) || failure.Outcome != bloodhound.UploadOutcomeDefinite || failure.Status != http.StatusBadRequest {
		t.Fatalf("error = %v, want definite schema rejection", probe.err)
	}
	if probe.schemaCalls != 1 || probe.dataCalls != 0 {
		t.Fatalf("schema calls = %d, data calls = %d; want 1 and 0", probe.schemaCalls, probe.dataCalls)
	}
	outcome := readSchemaOutcome(t, probe.dbPath)
	if outcome.Outcome != "rejected" || outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeDefinite || outcome.Error.Status != http.StatusBadRequest {
		t.Fatalf("schema outcome = %+v", outcome)
	}
	if _, err := os.Stat(guardedUploadReceiptPath(probe.dbPath, uploadProbeReceiver)); !os.IsNotExist(err) {
		t.Fatalf("data receipt exists after schema rejection: %v", err)
	}
}

// TestBHUploadGuardedSchemaRedirectIsAmbiguous verifies a mutation redirect is neither followed nor treated as generic graph fallback.
func TestBHUploadGuardedSchemaRedirectIsAmbiguous(t *testing.T) {
	redirectCalls := 0
	redirected := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectCalls++
		w.WriteHeader(http.StatusOK)
	}))
	defer redirected.Close()
	probe := runBloodhoundUploadProbe(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirected.URL, http.StatusTemporaryRedirect)
	})
	var failure *bloodhound.SavedQueryFailure
	if !errors.As(probe.err, &failure) || failure.Outcome != bloodhound.UploadOutcomeAmbiguous || failure.Status != http.StatusTemporaryRedirect {
		t.Fatalf("error = %v, want ambiguous redirect outcome", probe.err)
	}
	if probe.schemaCalls != 1 || probe.dataCalls != 0 || redirectCalls != 0 {
		t.Fatalf("schema calls = %d, data calls = %d, redirected calls = %d; want 1, 0, 0",
			probe.schemaCalls, probe.dataCalls, redirectCalls)
	}
	outcome := readSchemaOutcome(t, probe.dbPath)
	if outcome.Outcome != "uncertain" || outcome.Error == nil || outcome.Error.Kind != bloodhound.UploadOutcomeAmbiguous || outcome.Error.Status != http.StatusTemporaryRedirect {
		t.Fatalf("schema outcome = %+v", outcome)
	}
}

// TestBHUploadGuardedSchemaFallbackRequiresBothReceipts verifies generic graph mode proceeds to one complete data lifecycle.
func TestBHUploadGuardedSchemaFallbackRequiresBothReceipts(t *testing.T) {
	probe := runBloodhoundUploadProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	if probe.err != nil {
		t.Fatalf("generic graph fallback: %v (stderr %q)", probe.err, probe.stderr)
	}
	if probe.schemaCalls != 1 || probe.dataCalls != 3 {
		t.Fatalf("schema calls = %d, data calls = %d; want 1 and 3", probe.schemaCalls, probe.dataCalls)
	}
	schema := readSchemaOutcome(t, probe.dbPath)
	if schema.Outcome != "complete" || schema.Stage != "end-accepted" || schema.HTTPStatus != http.StatusNotFound || schema.ReceiverOperationID != uploadProbeReceiver {
		t.Fatalf("schema receipt = %+v", schema)
	}
	upload := readUploadOutcome(t, probe.dbPath)
	if upload.Outcome != "complete" || upload.Stage != "end-accepted" || upload.NativeJobID != 42 || upload.ReceiverOperationID != uploadProbeReceiver || upload.ZipSHA256 == "" {
		t.Fatalf("upload receipt = %+v", upload)
	}
}

// TestBHUploadGuardedOperationsUseResolvedDefaultDB verifies omitted --db still reaches durable schema and data fences.
func TestBHUploadGuardedOperationsUseResolvedDefaultDB(t *testing.T) {
	probe := runBloodhoundDefaultDBUploadProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	if probe.err != nil {
		t.Fatalf("upload with omitted --db: %v", probe.err)
	}
	if probe.schemaCalls != 1 || probe.dataCalls != 3 {
		t.Fatalf("default DB upload calls = schema %d data %d, want 1 and 3", probe.schemaCalls, probe.dataCalls)
	}
	if outcome := readSchemaOutcome(t, probe.dbPath); outcome.Outcome != "complete" {
		t.Fatalf("default DB schema outcome = %+v", outcome)
	}
	if outcome := readUploadOutcome(t, probe.dbPath); outcome.Outcome != "complete" {
		t.Fatalf("default DB upload outcome = %+v", outcome)
	}
}

// resetBloodhoundCredentialProbe isolates global CLI and Viper credential settings for one authentication test.
func resetBloodhoundCredentialProbe(t *testing.T) {
	t.Helper()
	oldID, oldKey, oldReceiver := bhTokenID, bhTokenKey, bhReceiverOperationID
	keys := []string{"bh-token-id", "bh-token-key", "bh-token-id-file", "bh-token-key-file"}
	oldValues := make(map[string]string, len(keys))
	for _, key := range keys {
		oldValues[key] = viper.GetString(key)
		viper.Set(key, "")
	}
	t.Cleanup(func() {
		bhTokenID, bhTokenKey, bhReceiverOperationID = oldID, oldKey, oldReceiver
		for _, key := range keys {
			viper.Set(key, oldValues[key])
		}
	})
	bhTokenID, bhTokenKey, bhReceiverOperationID = "", "", uploadProbeReceiver
}

// TestBHGuardedAuthRequiresPrivateCredentialFiles verifies direct secrets are guard-incompatible while legacy direct values remain supported.
func TestBHGuardedAuthRequiresPrivateCredentialFiles(t *testing.T) {
	t.Run("receiver guard rejects direct values", func(t *testing.T) {
		resetBloodhoundCredentialProbe(t)
		bhTokenID, bhTokenKey = "direct-id", "direct-key"
		viper.Set("bh-token-id", "direct-id")
		viper.Set("bh-token-key", "direct-key")
		if _, err := bhAuth(); err == nil {
			t.Fatal("receiver-aware authentication accepted direct credentials")
		}
	})

	t.Run("receiver guard reads exact private files", func(t *testing.T) {
		resetBloodhoundCredentialProbe(t)
		viper.Set("bh-token-id-file", writeCredentialFixture(t, "guard-id", "file-id\n", 0o400))
		viper.Set("bh-token-key-file", writeCredentialFixture(t, "guard-key", "file-key\n", 0o600))
		if _, err := bhAuth(); err != nil {
			t.Fatalf("private guard credential files: %v", err)
		}
	})

	t.Run("legacy direct values remain supported", func(t *testing.T) {
		resetBloodhoundCredentialProbe(t)
		bhReceiverOperationID = ""
		viper.Set("bh-token-id", "legacy-id")
		viper.Set("bh-token-key", "legacy-key")
		if _, err := bhAuth(); err != nil {
			t.Fatalf("legacy direct authentication: %v", err)
		}
	})
}

// TestBHGuardedAuthRejectsNonPrivateCredentialFiles verifies exact 0400/0600 regular files at the guarded boundary.
func TestBHGuardedAuthRejectsNonPrivateCredentialFiles(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o700} {
		t.Run(mode.String(), func(t *testing.T) {
			resetBloodhoundCredentialProbe(t)
			viper.Set("bh-token-id-file", writeCredentialFixture(t, "guard-id", "file-id\n", mode))
			viper.Set("bh-token-key-file", writeCredentialFixture(t, "guard-key", "file-key\n", 0o600))
			if _, err := bhAuth(); err == nil {
				t.Fatalf("receiver guard accepted credential file mode %s", mode)
			}
		})
	}
}

// TestBloodhoundPreRunInitializesResolvedDefaultDB verifies omitted --db does not leave a silent nil store.
func TestBloodhoundPreRunInitializesResolvedDefaultDB(t *testing.T) {
	resetBloodhoundCredentialProbe(t)
	oldDBSetting := viper.GetString("db")
	oldReceiverSetting := viper.GetString("receiver-operation-id")
	oldDBPath, oldNoDB, oldStore, oldURL := dbPath, noDB, cliStore, bhURL
	t.Cleanup(func() {
		viper.Set("db", oldDBSetting)
		viper.Set("receiver-operation-id", oldReceiverSetting)
		dbPath, noDB, cliStore, bhURL = oldDBPath, oldNoDB, oldStore, oldURL
	})
	viper.Set("db", "")
	viper.Set("receiver-operation-id", "")
	cliStore = nil
	noDB = false
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	wantPath := defaultDBPath()
	if err := bloodhoundCmd.PersistentPreRunE(bloodhoundCmd, nil); err != nil {
		t.Fatalf("BloodHound pre-run with omitted --db: %v", err)
	}
	t.Cleanup(func() {
		if cliStore != nil {
			_ = cliStore.Close()
		}
	})
	if dbPath != wantPath {
		t.Fatalf("resolved DB path = %q, want %q", dbPath, wantPath)
	}
	if cliStore == nil {
		t.Fatal("omitted --db left a nil store without a returned error")
	}
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("default database not created: %v", err)
	}
}
