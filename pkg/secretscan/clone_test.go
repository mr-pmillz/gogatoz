package secretscan

import (
	"context"
	"os"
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

// TestCloneProjectUsesPrivateCredentialHelper proves that the token never reaches Git argv.
func TestCloneProjectUsesPrivateCredentialHelper(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "git-args")
	credentialsPath := filepath.Join(dir, "git-credentials")
	fakeGit := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > " + argsPath + "\n" +
		"helper=\n" +
		"for arg in \"$@\"; do case \"$arg\" in credential.helper=*) helper=${arg#credential.helper=};; esac; done\n" +
		"test -n \"$helper\"\n" +
		"printf 'protocol=https\\nhost=gitlab.local\\n\\n' | \"$helper\" get > " + credentialsPath + "\n"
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
	if string(credentials) != "username=oauth2\npassword="+token+"\n" {
		t.Errorf("unexpected helper response: %q", credentials)
	}
	var helper string
	for _, arg := range strings.Split(args, "\n") {
		if value, found := strings.CutPrefix(arg, "credential.helper="); found {
			helper = value
		}
	}
	if helper == "" {
		t.Fatalf("Git argv has no credential helper: %q", args)
	}
	if _, err := os.Stat(filepath.Dir(helper)); !os.IsNotExist(err) { //nolint:gosec // helper is the exact path emitted by the helper contract under test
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
