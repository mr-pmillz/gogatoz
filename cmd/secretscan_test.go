package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/secretscan"
)

func TestRenderSecretScanTextIncludesSecret(t *testing.T) {
	results := []secretscan.ScanResult{{
		PathWithNamespace: "team/project",
		Findings: []secretscan.SecretFinding{{
			Scanner: "betterleaks",
			RuleID:  "fixture",
			File:    "config.env",
			Line:    7,
			Secret:  "training-secret-value",
		}},
		FindingsCount: 1,
	}}
	var output bytes.Buffer
	if err := renderSecretScanText(&output, results, secretscan.BuildSummary(results)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Secret", "team/project", "betterleaks", "fixture", "config.env", "7", "training-secret-value"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("output does not contain %q: %s", want, output.String())
		}
	}
}

func TestDisplaySecretEscapesControls(t *testing.T) {
	if got := displaySecret("plain-value"); got != "plain-value" {
		t.Errorf("plain secret = %q", got)
	}
	if got := displaySecret("line1\nline2\x1b[31m"); got != `"line1\nline2\x1b[31m"` {
		t.Errorf("controlled secret = %q", got)
	}
}
