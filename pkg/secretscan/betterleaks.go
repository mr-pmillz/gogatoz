package secretscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

const betterleaksName = "betterleaks"

func betterleaksScanner() *Scanner {
	return &Scanner{Name: betterleaksName, BinaryName: betterleaksName, scanWithOptionsFn: runBetterleaks}
}

func runBetterleaks(ctx context.Context, repoPath string, opts ScanOptions) ([]SecretFinding, error) {
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := []string{"filesystem", "--validate=false", "--analyze=false", "--exit-code=0", "--jsonl", "--output=-"}
	if opts.Redact {
		args = append(args, "--redact=100")
	}
	args = append(args, "--", repoPath)
	cmd := exec.CommandContext(scanCtx, betterleaksName, args...)
	policyPath, err := configureBetterleaks(cmd)
	if err != nil {
		return nil, err
	}
	if policyPath != "" {
		defer os.Remove(policyPath)
	}
	// Diagnostics can include matched input. Only the structured report is needed.
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start betterleaks: %w", err)
	}
	findings, parseErr := parseBetterleaksOutput(stdout)
	if parseErr != nil {
		cancel() // The parser has stopped reading the child's output.
	}
	waitErr := cmd.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if waitErr != nil {
		return nil, fmt.Errorf("run betterleaks: %w", errors.Join(waitErr, parseErr))
	}
	return findings, parseErr
}

// Betterleaks v2 JSONL ends with scan metadata, including for a clean scan.
// Decode only the fields used for remediation. Matches and context can contain secrets.
type betterleaksRecord struct {
	SchemaVersion string `json:"schema_version"`
	Finding       *struct {
		RuleID      string `json:"rule_id"`
		Description string `json:"description"`
		Location    struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
		} `json:"location"`
		Match struct {
			Entropy float64 `json:"entropy"`
			Full    string  `json:"full"`
			Value   string  `json:"value"`
		} `json:"match"`
	} `json:"finding"`
	Scan *struct {
		State       string `json:"state"`
		NumFindings *int   `json:"num_findings"`
		Source      struct {
			Type string `json:"type"`
		} `json:"source"`
	} `json:"scan"`
}

func parseBetterleaksOutput(r io.Reader) ([]SecretFinding, error) {
	dec := json.NewDecoder(r)
	var findings []SecretFinding
	var complete bool
	for {
		var record betterleaksRecord
		err := dec.Decode(&record)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid betterleaks JSON near byte %d", dec.InputOffset())
		}
		if complete || record.SchemaVersion != "1" {
			return nil, errors.New("unexpected betterleaks report record")
		}
		if s := record.Scan; s != nil {
			if record.Finding != nil || s.State != "complete" || s.Source.Type != "filesystem" {
				return nil, errors.New("betterleaks did not report a completed filesystem scan")
			}
			if s.NumFindings == nil || *s.NumFindings != len(findings) {
				return nil, errors.New("betterleaks finding count does not match its report")
			}
			complete = true
			continue
		}
		f := record.Finding
		if f == nil || f.RuleID == "" {
			return nil, errors.New("betterleaks finding is missing its rule ID")
		}
		secret := f.Match.Value
		if secret == "" {
			secret = f.Match.Full
		}
		findings = append(findings, SecretFinding{
			Scanner:     betterleaksName,
			RuleID:      f.RuleID,
			Description: f.Description,
			File:        f.Location.Path,
			Line:        f.Location.StartLine,
			Entropy:     f.Match.Entropy,
			Secret:      secret,
		})
	}
	if !complete {
		return nil, errors.New("betterleaks report is missing its scan summary")
	}
	return findings, nil
}
