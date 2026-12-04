package cmd

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Run the actual Cobra command tree with fresh flag bindings and an in-memory HTTP receiver.
func TestCredentialCLIProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if os.Getenv("GOGATOZ_TEST_CREDENTIAL_CLI") != "1" || i < 0 {
		return
	}
	calls := 0
	http.DefaultTransport = guardedUploadRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "bloodhound.invalid" || r.Header.Get("Authorization") != "bhesignature fixture-id" || r.Header.Get("Signature") == "" {
			t.Fatal("unexpected destination or file-backed authentication")
		}
		body := `{}`
		switch {
		case r.Method == http.MethodGet:
			body = `{"data":[]}`
		case r.Method == http.MethodPost:
			body = `{"data":{"id":21}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	args := os.Args[i+1:]
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(args, "bloodhound") && calls == 0 {
		t.Fatal("guarded command issued no signed request")
	}
	if want := os.Getenv("GOGATOZ_TEST_DESTINATION"); want != "" && (gitlabURL != want || token != "fixture-token") {
		t.Fatal("command selected unexpected GitLab credentials or destination")
	}
}

func credentialCLIFixture(t *testing.T, dir string, env, args []string) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestCredentialCLIProcess$", "--"}, args...)...)
	command.Dir = dir
	command.Env = []string{"GOGATOZ_TEST_CREDENTIAL_CLI=1"}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SystemRoot", "USERPROFILE", "LOCALAPPDATA"} {
		if val, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+val)
		}
	}
	command.Env = append(command.Env, env...)
	out, err := command.CombinedOutput()
	return string(out), err
}

func TestGuardedCredentialCLI(t *testing.T) {
	for _, mode := range []string{"schema", "queries", "upload"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"bloodhound", mode, "--receiver-operation-id", uploadProbeReceiver, "--url", "https://bloodhound.invalid",
				"--db", filepath.Join(dir, "results.db"), "--token-id-file", writeCredentialFixture(t, "id", "fixture-id", 0o600),
				"--token-key-file", writeCredentialFixture(t, "key", "fixture-key", 0o400)}
			if mode == "upload" {
				args = append(args, "--input", writeReportInputFixture(t, "{}\n"))
			}
			if output, err := credentialCLIFixture(t, dir, nil, args); err != nil {
				t.Fatalf("full %s command: %v\n%s", mode, err, output)
			}
		})
	}
}

func TestCredentialCLITrustsExplicitConfigAndOverrides(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".gogatoz.yaml")
	credential := writeCredentialFixture(t, "gitlab.token", "fixture-token", 0o600)
	if err := os.WriteFile(config, []byte(fmt.Sprintf("config: %q\ntoken-file: %q\ngitlab-url: https://checkout.invalid\n", config, credential)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		args, env     []string
		want, refused string
	}{
		{name: "implicit path refused", refused: "for token-file"},
		{name: "implicit destination refused", args: []string{"--token-file", credential}, refused: "for gitlab-url"},
		{name: "explicit file", args: []string{"--config", config}, want: "https://checkout.invalid"},
		{name: "explicit file environment", env: []string{"GOGATOZ_CONFIG=" + config}, want: "https://checkout.invalid"},
		{name: "explicit flags", args: []string{"--token-file", credential, "--gitlab-url", "https://trusted.invalid"}, want: "https://trusted.invalid"},
		{name: "explicit environment", env: []string{"GOGATOZ_TOKEN_FILE=" + credential, "GITLAB_URL=https://trusted.invalid"}, want: "https://trusted.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"config", "show", "--no-db"}, tc.args...)
			out, err := credentialCLIFixture(t, dir, append(tc.env, "GOGATOZ_TEST_DESTINATION="+tc.want), args)
			if tc.refused != "" {
				if err == nil || !strings.Contains(out, tc.refused) || strings.Contains(out, "fixture-token") {
					t.Fatalf("expected credential source refusal, got %v\n%s", err, out)
				}
			} else if err != nil {
				t.Fatalf("explicit configuration failed: %v\n%s", err, out)
			}
		})
	}
}
