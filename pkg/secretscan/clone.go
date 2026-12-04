package secretscan

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// CloneDestPath returns the local directory path for a project based on its
// namespace. For example, "group/subgroup/project" becomes
// outputDir/group/subgroup/project.
func CloneDestPath(outputDir, pathWithNamespace string) string {
	return filepath.Join(outputDir, filepath.FromSlash(pathWithNamespace))
}

// CloneProject clones a GitLab repository into destPath without exposing token
// in Git's process arguments. Authenticated clones use a short-lived private
// credential helper; depth 0 requests full history.
func CloneProject(ctx context.Context, httpURL, token, destPath string, depth int) error {
	cloneURL := httpURL
	args := make([]string, 0, 8)
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if token != "" {
		if strings.ContainsAny(token, "\x00\r\n") {
			return fmt.Errorf("GitLab token must be one line")
		}
		u, err := url.Parse(httpURL)
		if err != nil {
			return fmt.Errorf("parse clone URL: %w", err)
		}
		// Any pre-existing URL identity is replaced by the helper, matching the
		// previous behavior without putting either credential in process argv.
		u.User = nil
		cloneURL = u.String()
		helper, cleanup, err := privateGitCredentialHelper(token)
		if err != nil {
			return err
		}
		defer cleanup()
		// Git evaluates helper commands in a shell. Keep the path in a quoted
		// variable so even a temporary directory containing spaces is literal.
		env = append(env, "GOGATOZ_GIT_CREDENTIAL_HELPER="+filepath.ToSlash(helper))
		args = append(args, "-c", "credential.helper=", "-c", `credential.helper=!exec "$GOGATOZ_GIT_CREDENTIAL_HELPER"`)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}

	args = append(args, "clone", "--quiet")
	if depth > 0 {
		args = append(args, "--depth", strconv.Itoa(depth))
	}
	args = append(args, cloneURL, destPath)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		// Sanitize output to avoid leaking token
		sanitized := sanitizeOutput(string(out), token)
		return fmt.Errorf("git clone %s: %s: %w", sanitizePath(httpURL), sanitized, err)
	}
	return nil
}

// privateGitCredentialHelper stages a 0700 helper directory and 0600 token file.
// Its argv-safe helper reads the token only when Git asks for credentials.
func privateGitCredentialHelper(token string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "gogatoz-git-credential-")
	if err != nil {
		return "", nil, fmt.Errorf("create private Git credential directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	fail := func(cause error) (string, func(), error) {
		cleanup()
		return "", nil, cause
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(token), 0o600); err != nil {
		return fail(fmt.Errorf("write private Git credential: %w", err))
	}
	const helperScript = `#!/bin/sh
if [ "${1:-}" != "get" ]; then
    exit 0
fi
cat >/dev/null
printf 'username=oauth2\npassword='
cat "$(dirname "$0")/token"
printf '\n'
`
	helperPath := filepath.Join(dir, "credential-helper")
	if err := os.WriteFile(helperPath, []byte(helperScript), 0o700); err != nil {
		return fail(fmt.Errorf("write private Git credential helper: %w", err))
	}
	return helperPath, cleanup, nil
}

// DiscoverRepos walks a directory tree and returns paths to directories
// containing a .git subdirectory. This supports the --scan-dir flag.
func DiscoverRepos(root string) ([]string, error) {
	var repos []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip inaccessible dirs
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == ".git" {
			repos = append(repos, filepath.Dir(path))
			return filepath.SkipDir
		}
		return nil
	})
	return repos, err
}

// sanitizeOutput removes tokens from error messages.
func sanitizeOutput(output, token string) string {
	if token == "" {
		return strings.TrimSpace(output)
	}
	return strings.TrimSpace(strings.ReplaceAll(output, token, "***"))
}

// sanitizePath extracts just the path portion from a URL for safe logging.
func sanitizePath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<url>"
	}
	return u.Path
}
