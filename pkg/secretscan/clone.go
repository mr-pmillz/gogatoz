package secretscan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rogpeppe/go-internal/lockedfile"
)

// CloneDestPath returns the local directory path for a project based on its
// namespace. For example, "group/subgroup/project" becomes
// outputDir/group/subgroup/project.
func CloneDestPath(outputDir, pathWithNamespace string) string {
	return filepath.Join(outputDir, filepath.FromSlash(pathWithNamespace))
}

// prepareCloneDest creates namespace directories within the chosen output root.
func prepareCloneDest(outputDir, namespace string) (string, error) {
	relative, err := filepath.Localize(namespace)
	if err != nil || relative == "." {
		return "", fmt.Errorf("invalid project path %q", namespace)
	}
	outputDir = filepath.Clean(outputDir)
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(relative), 0o750); err != nil {
		return "", fmt.Errorf("create project namespace: %w", err)
	}
	return filepath.Join(outputDir, relative), nil
}

// CloneProject reuses a matching local checkout or clones it at the requested
// depth. Depth zero requests full history when creating a checkout.
func CloneProject(ctx context.Context, httpURL, token, destPath string, depth int) error {
	_, err := prepareCheckout(ctx, httpURL, token, destPath, depth, false)
	return err
}

type checkout struct {
	path    string
	cleanup func() error // Set only for a private, disposable clone.
}

func prepareCheckout(ctx context.Context, httpURL, token, destPath string, depth int, discard bool) (checkout, error) {
	if strings.ContainsAny(token, "\x00\r\n") {
		return checkout{}, fmt.Errorf("GitLab token must be one line")
	}
	parent := filepath.Dir(destPath)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return checkout{}, fmt.Errorf("create parent dir: %w", err)
	}
	// Two invocations may share a destination. Finish preparing the working
	// tree before another invocation scans it.
	lock, err := openCheckoutLock(filepath.Join(parent, "."+filepath.Base(destPath)+".gogatoz.lock"))
	if err != nil {
		return checkout{}, fmt.Errorf("lock checkout %q: %w", destPath, err)
	}
	defer lock.Close()
	if err := ctx.Err(); err != nil {
		return checkout{}, err
	}
	info, err := os.Lstat(destPath)
	if err == nil {
		reuse, err := reusableCheckout(ctx, httpURL, destPath, info)
		if err != nil || reuse {
			return checkout{path: destPath}, err
		}
		if !discard {
			// Git accepts an existing empty directory and preserves its permissions.
			return checkout{path: destPath}, gitClone(ctx, httpURL, token, destPath, depth)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return checkout{}, err
	}

	stage, err := os.MkdirTemp(parent, ".gogatoz-clone-*")
	if err != nil {
		return checkout{}, err
	}
	cleanup := func() error { return os.RemoveAll(stage) }
	path := filepath.Join(stage, "repo")
	if err := gitClone(ctx, httpURL, token, path, depth); err != nil {
		return checkout{}, errors.Join(err, cleanup())
	}
	if discard {
		return checkout{path: path, cleanup: cleanup}, nil
	}
	// Publish a complete checkout so an interrupted clone cannot be reused.
	err = os.Rename(path, destPath)
	return checkout{path: destPath}, errors.Join(err, cleanup())
}

func openCheckoutLock(path string) (*lockedfile.File, error) {
	// Exclusive creation also rejects dangling symlinks in an existing output tree.
	f, err := lockedfile.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if !errors.Is(err, os.ErrExist) {
		return f, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular lock file at %q", path)
	}
	return lockedfile.OpenFile(path, os.O_RDWR, 0)
}

func reusableCheckout(ctx context.Context, httpURL, destPath string, info os.FileInfo) (bool, error) {
	if !info.IsDir() {
		return false, fmt.Errorf("checkout destination %q must be a directory", destPath)
	}
	meta, err := os.Lstat(filepath.Join(destPath, ".git"))
	if errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(destPath)
		if err != nil {
			return false, err
		}
		if len(entries) > 0 {
			return false, fmt.Errorf("checkout destination %q is occupied by non-repository files (choose another output directory)", destPath)
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !meta.IsDir() && !meta.Mode().IsRegular() {
		return false, fmt.Errorf("invalid Git metadata at %q", destPath)
	}
	// Git can discover an enclosing repository. Verify this exact worktree.
	top, err := exec.CommandContext(ctx, "git", "-C", destPath, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return false, fmt.Errorf("invalid Git worktree at %q: %w", destPath, err)
	}
	topInfo, err := os.Stat(strings.TrimRight(string(top), "\r\n"))
	if err != nil || !os.SameFile(info, topInfo) {
		return false, fmt.Errorf("checkout destination %q is not a worktree root", destPath)
	}
	// Read the stored origin locally. It can contain credentials in older clones.
	cmd := exec.CommandContext(ctx, "git", "-C", destPath, "config", "--local", "--no-includes", "--null", "--get", "remote.origin.url")
	origin, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("cannot identify the Git origin of %q: %w", destPath, err)
	}
	if cloneIdentity(strings.TrimSuffix(string(origin), "\x00")) != cloneIdentity(httpURL) {
		return false, fmt.Errorf("checkout %q has a different origin (choose another output directory)", destPath)
	}
	return true, nil
}

// Older authenticated clones may have stored userinfo in their origin.
func cloneIdentity(raw string) string {
	u, err := url.Parse(raw)
	if err == nil {
		if u.Scheme == "" && u.Host == "" {
			if abs, err := filepath.Abs(raw); err == nil {
				return abs
			}
		}
		if u.Host != "" {
			u.User = nil
			return u.String()
		}
	}
	return raw
}

func gitClone(ctx context.Context, httpURL, token, destPath string, depth int) error {
	cloneURL := httpURL
	args := make([]string, 0, 8)
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if token != "" {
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

	args = append(args, "clone", "--quiet")
	if depth > 0 {
		args = append(args, "--depth", strconv.Itoa(depth))
	}
	args = append(args, "--", cloneURL, destPath)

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
