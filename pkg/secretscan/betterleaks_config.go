package secretscan

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/pelletier/go-toml/v2"
)

// Betterleaks' filesystem source visits .git unless its source prefilter skips it.
const gitMetadataPrefilter = `attributes["path"] matches "(?i)(^|/)[.]git(/|$)"`

// configureBetterleaks keeps the caller's rules and adds the working-tree boundary.
// It returns a temporary policy path to remove if the caller supplied custom rules.
func configureBetterleaks(cmd *exec.Cmd) (string, error) {
	path := os.Getenv("BETTERLEAKS_CONFIG")
	content := []byte(os.Getenv("BETTERLEAKS_CONFIG_TOML"))
	if path == "" && len(content) == 0 {
		policy := "prefilter = '" + gitMetadataPrefilter + "'\n[extend]\nuseDefault = true\n"
		cmd.Env = append(cmd.Environ(), "BETTERLEAKS_CONFIG_TOML="+policy)
		return "", nil
	}
	if path != "" {
		var err error
		content, err = os.ReadFile(path) //nolint:gosec // BETTERLEAKS_CONFIG names the host operator's policy file.
		if err != nil {
			return "", fmt.Errorf("read Betterleaks configuration: %w", err)
		}
	}
	// Edit the top-level policy so existing extension chains retain their full depth.
	policy := make(map[string]any)
	if err := toml.Unmarshal(content, &policy); err != nil {
		return "", errors.New("invalid Betterleaks TOML configuration")
	}
	filter := gitMetadataPrefilter
	if existing, ok := policy["prefilter"]; ok {
		expr, ok := existing.(string)
		if !ok {
			return "", errors.New("betterleaks prefilter must be a string")
		}
		if expr != "" {
			filter += " || (\n" + expr + "\n)"
		}
	}
	policy["prefilter"] = filter
	f, err := os.CreateTemp("", "gogatoz-betterleaks-*.toml")
	if err != nil {
		return "", err
	}
	writeErr := toml.NewEncoder(f).Encode(policy)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("write Betterleaks configuration: %w", err)
	}
	cmd.Env = append(cmd.Environ(), "BETTERLEAKS_CONFIG="+f.Name())
	return f.Name(), nil
}
