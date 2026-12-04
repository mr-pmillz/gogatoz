package secretscan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

//nolint:gosec // test credentials are intentional
func TestScanOneProject_scanDir(t *testing.T) {
	// Create a temp repo with a fake secret file
	root := t.TempDir()
	repoDir := filepath.Join(root, "test-org", "test-project")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Write a file with a fake secret
	if err := os.WriteFile(filepath.Join(repoDir, "config.env"), []byte("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	proj := projectInfo{
		PathWithNamespace: "test-org/test-project",
	}

	// Create a fake scanner that returns canned results
	fakeScanner := &Scanner{
		Name:       "fake",
		BinaryName: "true", // always available
		scanFn: func(ctx context.Context, repoPath string) ([]SecretFinding, error) {
			return []SecretFinding{
				{
					Scanner: "fake",
					RuleID:  "aws-key",
					File:    "config.env",
					Line:    1,
					Secret:  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				},
			}, nil
		},
	}

	opts := Options{
		ScanDir: root,
	}

	result := scanOneProject(context.Background(), proj, []*Scanner{fakeScanner}, "", opts)

	if result.Error != "" {
		t.Errorf("unexpected error: %s", result.Error)
	}
	if result.FindingsCount != 1 {
		t.Errorf("FindingsCount = %d, want 1", result.FindingsCount)
	}
	if result.Findings[0].RuleID != "aws-key" {
		t.Errorf("RuleID = %q", result.Findings[0].RuleID)
	}
}

func TestScanOneProject_redact(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "org", "proj")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}

	fakeScanner := &Scanner{
		Name:       "fake",
		BinaryName: "true",
		scanFn: func(ctx context.Context, repoPath string) ([]SecretFinding, error) {
			return []SecretFinding{
				{Scanner: "fake", Secret: "ghp_1234567890abcdef"},
			}, nil
		},
	}

	opts := Options{
		ScanDir: root,
		Redact:  true,
	}

	result := scanOneProject(context.Background(), projectInfo{PathWithNamespace: "org/proj"}, []*Scanner{fakeScanner}, "", opts)
	if result.Findings[0].Secret != "ghp_****cdef" {
		t.Errorf("expected redacted secret, got %q", result.Findings[0].Secret)
	}
}

func TestScanOneProjectRedactionContractForEveryScanner(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "org", "proj", ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	const secret = "CTF_DEMO_A1B2C3D4E5F6" //nolint:gosec // Synthetic scanner contract fixture.
	for _, scannerName := range []string{"betterleaks", "gitleaks", "trufflehog", "titus"} {
		t.Run(scannerName, func(t *testing.T) {
			scanner := &Scanner{
				Name: scannerName,
				scanFn: func(context.Context, string) ([]SecretFinding, error) {
					return []SecretFinding{{Scanner: scannerName, Secret: secret}}, nil
				},
			}
			project := projectInfo{PathWithNamespace: "org/proj"}
			raw := scanOneProject(t.Context(), project, []*Scanner{scanner}, "", Options{ScanDir: root})
			if raw.Error != "" || len(raw.Findings) != 1 || raw.Findings[0].Secret != secret {
				t.Fatalf("unredacted result = %+v", raw)
			}
			masked := scanOneProject(t.Context(), project, []*Scanner{scanner}, "", Options{ScanDir: root, Redact: true})
			if masked.Error != "" || len(masked.Findings) != 1 || masked.Findings[0].Secret == secret {
				t.Fatalf("redacted result = %+v", masked)
			}
		})
	}
}

func TestScanOneProject_discardRepos(t *testing.T) {
	// Skip if git is not available
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}

	// Create a temp dir to clone into
	outputDir := t.TempDir()

	// Create a bare git repo to clone from (local, fast)
	bareRepo := t.TempDir()
	for _, args := range [][]string{
		{"init", "--bare", bareRepo},
	} {
		cmd := exec.Command("git", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
	}

	// Init a temp repo and push to bare
	srcRepo := t.TempDir()
	for _, args := range [][]string{
		{"init", srcRepo},
		{"-C", srcRepo, "config", "user.email", "test@test.com"},
		{"-C", srcRepo, "config", "user.name", "Test"},
		{"-C", srcRepo, "commit", "--allow-empty", "-m", "init"},
		{"-C", srcRepo, "remote", "add", "origin", bareRepo},
		{"-C", srcRepo, "push", "origin", "master"},
	} {
		cmd := exec.Command("git", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
	}

	proj := projectInfo{
		PathWithNamespace: "test/repo",
		HTTPURLToRepo:     bareRepo,
	}

	fakeScanner := &Scanner{
		Name:       "fake",
		BinaryName: "true",
		scanFn: func(ctx context.Context, repoPath string) ([]SecretFinding, error) {
			return nil, nil
		},
	}

	opts := Options{
		OutputDir:    outputDir,
		CloneDepth:   1,
		DiscardRepos: true,
	}

	result := scanOneProject(context.Background(), proj, []*Scanner{fakeScanner}, "", opts)
	if result.Error != "" {
		t.Errorf("unexpected error: %s", result.Error)
	}

	// Verify the repo was removed
	clonePath := CloneDestPath(outputDir, "test/repo")
	if _, err := os.Stat(clonePath); !os.IsNotExist(err) {
		t.Errorf("expected clone dir to be removed, but it still exists: %s", clonePath)
	}
	if result.ClonePath != "" {
		t.Errorf("expected ClonePath to be empty after discard, got %q", result.ClonePath)
	}
}

func TestScanOneProjectReusesRetainedCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	source := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", "-b", "main", source},
		{"-C", source, "-c", "user.email=test@example.invalid", "-c", "user.name=Test", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "fixture"},
	} {
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	proj := projectInfo{PathWithNamespace: "team/project", HTTPURLToRepo: source}
	opts := Options{OutputDir: t.TempDir()}
	first := scanOneProject(t.Context(), proj, nil, "", opts)
	if first.Error != "" {
		t.Fatal(first.Error)
	}
	const contents = "local working-tree edit"
	marker := filepath.Join(first.ClonePath, "local.txt")
	if err := os.WriteFile(marker, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	secondScanner := &Scanner{Name: "second", scanFn: func(_ context.Context, path string) ([]SecretFinding, error) {
		got, err := os.ReadFile(filepath.Join(path, "local.txt"))
		if err != nil || string(got) != contents {
			t.Errorf("second scanner read %q, err = %v", got, err)
		}
		return nil, err
	}}
	opts.DiscardRepos = true
	second := scanOneProject(t.Context(), proj, []*Scanner{secondScanner}, "", opts)
	if second.Error != "" || second.ClonePath != first.ClonePath || !slices.Equal(second.Scanners, []string{"second"}) {
		t.Fatalf("repeat scan: %+v", second)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("retained checkout lost its local edit: %v", err)
	}
}

func TestRun_scanDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fixture executable")
	}
	root := t.TempDir()
	for _, p := range []string{"org/repo1/.git", "org/repo2/.git"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	installTestScanner(t, dir, "betterleaks", "#!/bin/sh\nprintf '%s\\n' '"+betterleaksClean+"'\n")
	got, err := Run(t.Context(), nil, "", Options{ScanDir: root, Concurrency: 2})
	if err != nil || len(got) != 2 {
		t.Fatalf("Run returned %d results, err = %v", len(got), err)
	}
	for _, r := range got {
		if r.Error != "" || !slices.Equal(r.Scanners, []string{"betterleaks"}) || r.FindingsCount != 0 {
			t.Errorf("unexpected result for %s: %+v", r.PathWithNamespace, r)
		}
	}
}

func TestRun_noOutputDirOrScanDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	installTestScanner(t, dir, "betterleaks", "")
	_, err := Run(t.Context(), nil, "", Options{})
	if err == nil || !strings.Contains(err.Error(), "GitLab client required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDiscoverRepos_integration(t *testing.T) {
	root := t.TempDir()

	// Create nested repos
	for _, r := range []string{"a/b/.git", "c/.git", "d/e/f/.git"} {
		if err := os.MkdirAll(filepath.Join(root, r), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	repos, err := DiscoverRepos(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 3 {
		t.Errorf("found %d repos, want 3", len(repos))
	}
}

// TestNormalizeCloneDepth distinguishes an omitted depth from an explicit full-history request.
func TestNormalizeCloneDepth(t *testing.T) {
	tests := []struct {
		name        string
		depth       int
		fullHistory bool
		want        int
		wantErr     bool
	}{
		{name: "omitted uses shallow default", want: 1},
		{name: "explicit depth", depth: 12, want: 12},
		{name: "explicit full history", fullHistory: true, want: 0},
		{name: "full history and depth conflict", depth: 1, fullHistory: true, wantErr: true},
		{name: "negative depth refused", depth: -1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeCloneDepth(tt.depth, tt.fullHistory)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeCloneDepth() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("normalizeCloneDepth() = %d, want %d", got, tt.want)
			}
		})
	}
}
