package secretscan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloneDestPath(t *testing.T) {
	tests := []struct {
		name      string
		outputDir string
		path      string
		want      string
	}{
		{"simple", "/out", "group/project", "/out/group/project"},
		{"nested", "/out", "org/sub/project", "/out/org/sub/project"},
		{"root_level", "/out", "myproject", "/out/myproject"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CloneDestPath(tt.outputDir, tt.path)
			if got != tt.want {
				t.Errorf("CloneDestPath(%q, %q) = %q, want %q", tt.outputDir, tt.path, got, tt.want)
			}
		})
	}
}

func TestDiscoverRepos(t *testing.T) {
	// Create temp directory structure with some git repos
	root := t.TempDir()

	// Create fake repos
	repos := []string{
		"group1/project1",
		"group1/project2",
		"group2/sub/project3",
	}
	for _, r := range repos {
		gitDir := filepath.Join(root, r, ".git")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	// Create a non-repo directory
	if err := os.MkdirAll(filepath.Join(root, "not-a-repo"), 0o750); err != nil {
		t.Fatal(err)
	}

	discovered, err := DiscoverRepos(root)
	if err != nil {
		t.Fatalf("DiscoverRepos() error = %v", err)
	}

	if len(discovered) != 3 {
		t.Errorf("DiscoverRepos() found %d repos, want 3", len(discovered))
	}

	// Verify all expected repos are found
	found := make(map[string]bool)
	for _, d := range discovered {
		rel, _ := filepath.Rel(root, d)
		found[rel] = true
	}
	for _, r := range repos {
		if !found[r] {
			t.Errorf("expected to find repo %q", r)
		}
	}
}

func TestSanitizeOutput(t *testing.T) {
	got := sanitizeOutput("fatal: could not read from remote glpat-secret123\n", "glpat-secret123")
	if got != "fatal: could not read from remote ***" {
		t.Errorf("sanitizeOutput() = %q", got)
	}
}

func TestCloneProject_badURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dest := filepath.Join(t.TempDir(), "repo")

	// Clone using file:// protocol to a nonexistent path — fails instantly
	err := CloneProject(ctx, "file:///nonexistent/path/repo.git", "", dest, 1)
	if err == nil {
		t.Fatal("expected error for invalid clone URL")
	}
}

func TestCloneProjectPreservesOccupiedDestination(t *testing.T) {
	dest := t.TempDir()
	marker := filepath.Join(dest, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep this file"), 0o600); err != nil {
		t.Fatal(err)
	}
	const expected = "https://gitlab.example.invalid/team/project.git"
	if err := CloneProject(t.Context(), expected, "", dest, 0); err == nil || !strings.Contains(err.Error(), "non-repository") {
		t.Fatalf("occupied destination: %v", err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	const stored = "https://old-user:fixture-credential@gitlab.example.invalid/team/project.git" //nolint:gosec // Synthetic userinfo tests compatibility with old clones.
	for _, args := range [][]string{{"init", "-q", dest}, {"-C", dest, "remote", "add", "origin", stored}} {
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("prepare fixture: %v: %s", err, out)
		}
	}
	if err := CloneProject(t.Context(), expected, "", dest, 0); err != nil {
		t.Fatalf("matching origin with legacy userinfo: %v", err)
	}
	err := CloneProject(t.Context(), "https://other.example.invalid/team/project.git", "", dest, 0)
	if err == nil || !strings.Contains(err.Error(), "different origin") || strings.Contains(err.Error(), "fixture-credential") {
		t.Fatalf("mismatched origin: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "keep this file" {
		t.Fatalf("original contents = %q, err = %v", data, err)
	}
}

func TestCloneProjectConcurrentIntoEmptyDirectory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	source := t.TempDir()
	if out, err := exec.CommandContext(t.Context(), "git", "init", "--bare", "-q", source).CombinedOutput(); err != nil {
		t.Fatalf("prepare fixture: %v: %s", err, out)
	}
	dest := t.TempDir()
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- CloneProject(t.Context(), source, "", dest, 0) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("concurrent clone: %v", err)
		}
	}
}

func TestPrepareCloneDestStaysInsideOutputDir(t *testing.T) {
	root := t.TempDir()
	if _, err := prepareCloneDest(root, "../outside"); err == nil {
		t.Fatal("accepted a project path outside the output directory")
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "team")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := prepareCloneDest(root, "team/group/project"); err == nil {
		t.Fatal("accepted an external namespace symlink")
	}
	if _, err := os.Stat(filepath.Join(outside, "group")); !os.IsNotExist(err) {
		t.Fatalf("external directory was modified: %v", err)
	}
	target := filepath.Join(outside, "lock")
	if err := os.Symlink(target, filepath.Join(root, ".project.gogatoz.lock")); err != nil {
		t.Fatal(err)
	}
	if err := CloneProject(t.Context(), outside, "", filepath.Join(root, "project"), 0); err == nil {
		t.Fatal("accepted a symbolic link for the project lock")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("external lock target was created: %v", err)
	}
}

// TestCloneProjectUsesPrivateCredentialHelper proves that the token never reaches Git argv.
func TestCloneProjectUsesPrivateCredentialHelper(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "git-args")
	credentialsPath := filepath.Join(dir, "git-credentials")
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is required for the credential protocol check")
	}
	t.Setenv("TEST_REAL_GIT", realGit)
	t.Setenv("TEST_GIT_DIR", dir)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "gitconfig"))
	if err := os.WriteFile(filepath.Join(dir, "gitconfig"), []byte("[credential]\n\thelper = !echo used >> \"$TEST_GIT_DIR/inherited\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "temp with ' quotes")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	const fakeGit = `#!/bin/sh
set -eu
printf '%s\n' "$@" > "$TEST_GIT_DIR/git-args"
printf '%s' "$GOGATOZ_GIT_CREDENTIAL_HELPER" > "$TEST_GIT_DIR/helper-path"
printf 'protocol=https\nhost=gitlab.local\n\n' | "$TEST_REAL_GIT" "$1" "$2" "$3" "$4" credential fill > "$TEST_GIT_DIR/git-credentials"
"$TEST_REAL_GIT" "$1" "$2" "$3" "$4" credential approve < "$TEST_GIT_DIR/git-credentials"
for dest do :; done
mkdir -p "$dest"
`
	gitPath := filepath.Join(dir, "git")
	if err := os.WriteFile(gitPath, []byte(fakeGit), 0o700); err != nil {
		t.Fatalf("write fake git: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	const token = "synthetic-clone-token"
	const repoURL = "https://gitlab.local/group/project.git"
	dest := filepath.Join(dir, "repo")
	if err := CloneProject(t.Context(), repoURL, token, dest, 0); err != nil {
		t.Fatalf("CloneProject() error = %v", err)
	}

	argsBytes, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read fake Git argv: %v", err)
	}
	args := string(argsBytes)
	if !strings.HasPrefix(args, "-c\ncredential.helper=\n-c\ncredential.helper=") {
		t.Fatalf("Git must reset inherited helpers before registering its private helper: %q", args)
	}
	if strings.Contains(args, token) || strings.Contains(args, "oauth2") {
		t.Errorf("Git argv contains credential material: %q", args)
	}
	if strings.Contains(args, "--depth") {
		t.Errorf("full-history clone unexpectedly has a depth limit: %q", args)
	}
	if !strings.Contains(args, repoURL) {
		t.Errorf("Git argv is missing the plain repository URL: %q", args)
	}

	credentials, err := os.ReadFile(credentialsPath)
	if err != nil {
		t.Fatalf("read helper response: %v", err)
	}
	if !strings.Contains(string(credentials), "username=oauth2\npassword="+token+"\n") {
		t.Error("private helper did not provide its credential")
	}
	if _, err := os.Stat(filepath.Join(dir, "inherited")); !os.IsNotExist(err) {
		t.Fatal("inherited helper received a credential operation")
	}
	helper, err := os.ReadFile(filepath.Join(dir, "helper-path"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(string(helper))); !os.IsNotExist(err) { //nolint:gosec // helper is the exact path emitted by the helper contract under test
		t.Errorf("private helper directory was not removed: %v", err)
	}
}

// TestCloneProjectRejectsMultilineToken prevents credential-response injection.
func TestCloneProjectRejectsMultilineToken(t *testing.T) {
	dir := t.TempDir()
	calledPath := filepath.Join(dir, "git-called")
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\nprintf called > "+calledPath+"\n"), 0o700); err != nil {
		t.Fatalf("write fake git: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := CloneProject(t.Context(), "https://gitlab.local/group/project.git", "first\nusername=other", filepath.Join(dir, "repo"), 1)
	if err == nil {
		t.Fatal("CloneProject() accepted a multiline credential")
	}
	if _, statErr := os.Stat(calledPath); !os.IsNotExist(statErr) {
		t.Errorf("Git ran despite the invalid credential: %v", statErr)
	}
}
