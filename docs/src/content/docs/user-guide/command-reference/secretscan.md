---
title: Secretscan Command
description: Clone and scan repos for secrets
---

The `secretscan` command uses Betterleaks by default to find hardcoded secrets in repository working trees. Scan existing checkouts with `--scan-dir`, or let GoGatoZ discover and clone GitLab projects.

## Basic Usage

```bash
gogatoz secretscan [options]
```

Authentication:

```bash
export GITLAB_TOKEN=glpat_xxx
export GITLAB_URL=https://gitlab.com   # optional, defaults to https://gitlab.com
```

You can also pass --token and --gitlab-url flags explicitly, or use `--no-token` for public projects. To avoid putting the token in argv or environment variables, use `--token-file /run/secrets/gitlab-token` with a `0400`/`0600` regular file. Authenticated clones invoke Git with a short-lived private credential helper, never a token-bearing URL in process arguments. The provided images include Git, Betterleaks, and TruffleHog.

## Options

Project discovery:
- `--query`                Search query filter for project discovery
- `--language`             Comma-separated language filter
- `--topic`                Comma-separated topic filter
- `--visibility`           Filter by visibility: `public`, `internal`, `private`
- `--membership`           Only projects the user is a member of
- `--owned`                Only projects owned by the user
- `--per-page`             Results per API page, max 100 (default: 50)
- `--max-pages`            Maximum pages to fetch, 0 = unlimited (default: 0)

Scanning:
- `--scanners`             Defaults to `betterleaks`. Accepts a comma-separated list of `betterleaks`, `trufflehog`, `gitleaks`, and `titus`, or `auto` for all installed scanners.
- `--clone-depth`          Git clone depth, 0 = full history (default: 1)
- `--concurrency`          Number of concurrent clone+scan workers (default: 4)
- `--scan-dir`             Scan pre-cloned repos in this directory (skips clone)
- `--discard-repos-after-scanning`  Remove repos cloned by this run after scanning (default: false)

Output:
- `-o, --output-dir`       Directory for cloned repos (required unless `--scan-dir`)
- `--output`               Write output to file (default: stdout)
- `--format`               Output format: `text`, `json`, `jsonl`
- `--redact`               Mask secret values in scanner output, reports, and storage (default: false). Without this flag, the text and structured reports include the matched value.

You can reuse an `--output-dir` when switching scanners. GoGatoZ scans each matching checkout at its current revision, including local edits, and clones any missing projects. Choose a fresh output directory to fetch the latest revision or apply a different clone depth. A project path occupied by unrelated files or a different repository is reported as a conflict.

Global flags (--token, --gitlab-url, --verbose, --insecure-skip-tls-verify, --ca-cert, rate/HTTP tuning) apply as usual.

## Scanner Requirements

For the default scan, install Betterleaks v2 and ensure the binary is on your `PATH`. To install the version bundled in the GoGatoZ images, run

```bash
go install github.com/betterleaks/betterleaks/v2@v2.0.0-rc.16
```

Other supported scanners can be selected with `--scanners`.

- **TruffleHog** -- `brew install trufflehog` or `pip install trufflehog`
- **Gitleaks** -- `brew install gitleaks` or download from GitHub
- **Titus** -- download from GitHub

## Examples

### Scan local checkouts with Betterleaks

```bash
gogatoz secretscan --scan-dir ./repos --format json
```

### Select multiple scanners

```bash
gogatoz secretscan --scan-dir ./repos --scanners betterleaks,trufflehog --redact
```

### Retain a full clone

```bash
gogatoz secretscan --query "" --clone-depth 0 -o ./scan-results
```

### Public projects only (no token)

```bash
gogatoz secretscan --query "" --no-token --visibility public -o ./scan-results
```

### Run all installed scanners

```bash
gogatoz secretscan --scan-dir /path/to/cloned/repos --scanners auto --redact
```

### Find hardcoded tokens across an organization

```bash
gogatoz secretscan \
  --query "" \
  --scanners trufflehog \
  --clone-depth 0 \
  --concurrency 8 \
  -o ./full-scan \
  --redact \
  --json > secrets-report.json
```

### Scan only CI-related projects

```bash
gogatoz secretscan \
  --query "ci runner deploy" \
  --membership \
  -o ./ci-scan
```

## Comparison with enumerate

| Feature | `enumerate` | `secretscan` |
|---------|------------|--------------|
| Scans | CI config (`.gitlab-ci.yml`) | Files in the working tree |
| Finds | CI/CD misconfigurations | Hardcoded secrets in code |
| Requires clone | No (API only) | Yes (clones repos) |
| Tools | Built-in rules engine | Betterleaks by default, optional TruffleHog, Gitleaks, or Titus |
| Speed | Fast (API-based) | Slower (clones + scans) |

These commands are complementary -- use both for full coverage.

## Notes

- Use `--discard-repos-after-scanning` when disk space is limited. Reused checkouts are retained.
- The `--clone-depth 0` flag fetches commit history for the retained clone. At every depth, scanners examine files in the current working tree. Files removed in earlier revisions are outside this scan.
- All supported scanners include matched values by default. With `--redact`, Betterleaks and Gitleaks redact their reports before GoGatoZ parses them, while GoGatoZ masks values returned by TruffleHog and Titus before rendering or persistence. A redacted result cannot later be unmasked. Rerun the scan without `--redact` to retrieve the value.
- Betterleaks runs in filesystem mode, skips `.git` metadata, and disables provider validation and analysis.
- The CLI writes partial results and exits with an error if any project scan fails.
- Respect GitLab rate limits when scanning many projects. Use `--concurrency` and the global rate/retry flags to tune throughput.
