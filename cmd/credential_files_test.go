package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/bloodhound"
	"github.com/spf13/viper"
)

// writeCredentialFixture creates a synthetic credential file with the requested mode.
func writeCredentialFixture(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write credential fixture: %v", err)
	}
	setCredentialFixtureAccess(t, path, mode)
	return path
}

// TestResolveCredentialValue verifies private-file loading without exposing credential material.
func TestResolveCredentialValue(t *testing.T) {
	valid := writeCredentialFixture(t, "valid.token", "file-token\n", 0o600)
	readOnly := writeCredentialFixture(t, "read-only.token", "read-only-token\n", 0o400)
	insecure := writeCredentialFixture(t, "insecure.token", "insecure-token\n", 0o644)
	embeddedNewline := writeCredentialFixture(t, "newline.token", "first\nsecond", 0o600)
	empty := writeCredentialFixture(t, "empty.token", "\n", 0o600)
	oversized := writeCredentialFixture(t, "oversized.token", strings.Repeat("x", 65537), 0o600)
	symlink := filepath.Join(t.TempDir(), "linked.token")
	if err := os.Symlink(valid, symlink); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatalf("create credential symlink: %v", err)
		}
		symlink = ""
	}

	tests := []struct {
		name    string
		path    string
		direct  string
		want    string
		wantErr bool
		errText string
	}{
		{name: "no inputs", want: ""},
		{name: "direct remains supported", direct: "direct-token", want: "direct-token"},
		{name: "private file", path: valid, want: "file-token"},
		{name: "read only file", path: readOnly, want: "read-only-token"},
		{name: "direct and file are ambiguous", path: valid, direct: "direct-token", wantErr: true},
		{name: "group or other readable", path: insecure, wantErr: true},
		{name: "symlink refused", path: symlink, wantErr: true},
		{name: "directory refused", path: t.TempDir(), wantErr: true},
		{name: "empty file refused", path: empty, wantErr: true},
		{name: "embedded newline refused", path: embeddedNewline, wantErr: true},
		{name: "oversized file refused", path: oversized, wantErr: true},
		{name: "missing file refused", path: filepath.Join(t.TempDir(), "missing"), wantErr: true, errText: "inspect --token-file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "symlink refused" && symlink == "" {
				t.Skip("creating symbolic links requires Windows Developer Mode or privilege")
			}
			got, err := resolveCredentialValue("token", tt.path, tt.direct)
			if (err != nil) != tt.wantErr {
				t.Fatalf("resolveCredentialValue() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.errText != "" && !strings.Contains(err.Error(), tt.errText) {
				t.Errorf("resolveCredentialValue() error = %v, want substring %q", err, tt.errText)
			}
			if got != tt.want {
				t.Errorf("resolveCredentialValue() = %q, want %q", got, tt.want)
			}
			if tt.wantErr && tt.direct != "" && err != nil && strings.Contains(err.Error(), tt.direct) {
				t.Errorf("error contains credential material: %v", err)
			}
		})
	}
}

// TestRootLoadsGitLabCredentialFile verifies the root command wires --token-file.
func TestRootLoadsGitLabCredentialFile(t *testing.T) {
	if rootCmd.PersistentFlags().Lookup("token-file") == nil {
		t.Fatal("root command has no --token-file flag")
	}
	path := writeCredentialFixture(t, "gitlab.token", "file-token\n", 0o600)
	oldToken, oldNoDB := token, noDB
	oldFile, oldNoDBSetting := viper.GetString("token-file"), viper.GetBool("no-db")
	defer func() {
		token, noDB = oldToken, oldNoDB
		viper.Set("token-file", oldFile)
		viper.Set("no-db", oldNoDBSetting)
	}()
	token, noDB = "", true
	viper.Set("token-file", path)
	viper.Set("no-db", true)
	if err := rootCmd.PersistentPreRunE(rootCmd, nil); err != nil {
		t.Fatalf("root PersistentPreRunE() error = %v", err)
	}
	if token != "file-token" {
		t.Errorf("token = %q, want file-token", token)
	}
}

// TestBloodHoundLoadsCredentialFiles verifies BloodHound's two private-file inputs.
func TestBloodHoundLoadsCredentialFiles(t *testing.T) {
	if bloodhoundCmd.PersistentFlags().Lookup("token-id-file") == nil ||
		bloodhoundCmd.PersistentFlags().Lookup("token-key-file") == nil {
		t.Fatal("bloodhound command is missing its private credential file flags")
	}
	idPath := writeCredentialFixture(t, "bloodhound-id.token", "file-id\n", 0o600)
	keyPath := writeCredentialFixture(t, "bloodhound-key.token", "file-key\n", 0o600)
	oldID, oldKey, oldNoDB := bhTokenID, bhTokenKey, noDB
	oldIDFile, oldKeyFile := viper.GetString("bh-token-id-file"), viper.GetString("bh-token-key-file")
	oldNoDBSetting := viper.GetBool("no-db")
	defer func() {
		bhTokenID, bhTokenKey, noDB = oldID, oldKey, oldNoDB
		viper.Set("bh-token-id-file", oldIDFile)
		viper.Set("bh-token-key-file", oldKeyFile)
		viper.Set("no-db", oldNoDBSetting)
	}()
	bhTokenID, bhTokenKey, noDB = "", "", true
	viper.Set("bh-token-id", "")
	viper.Set("bh-token-key", "")
	viper.Set("bh-token-id-file", idPath)
	viper.Set("bh-token-key-file", keyPath)
	viper.Set("no-db", true)
	if err := bloodhoundCmd.PersistentPreRunE(bloodhoundCmd, nil); err != nil {
		t.Fatalf("bloodhound PersistentPreRunE() error = %v", err)
	}
	auth, err := bhAuth()
	hmac, ok := auth.(*bloodhound.HMACAuth)
	if err != nil || !ok || hmac.TokenID != "file-id" || hmac.TokenKey != "file-key" {
		t.Errorf("expected HMAC authentication from private files: %v", err)
	}
}
