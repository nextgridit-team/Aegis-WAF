# Engineering standard

Aegis is a security product: its own code is part of the attack surface it sells. This page is the written standard every change meets. It is deliberately short enough to read in one sitting, and every rule in it is mechanically checked where a tool can check it.

The standard is enforced in three places, all running the same profile (`.golangci.yml` at the repository root, golangci-lint v2):

- `make lint` locally, and the development gate — lints only the lines you changed relative to `origin/main`.
- PR CI lints new and changed lines (`--new-from-rev` at the PR base) and runs `govulncheck ./...` on every pull request.
- A weekly scheduled `govulncheck` run on `main`; any reachable vulnerability fails.

Legacy code is not re-litigated on every PR: findings that predate a change do not block it (see [Legacy findings and the burn-down](#legacy-findings-and-the-burn-down)). New and changed lines must be clean.

## Rules

### 1. Every error is checked or propagated with context

An unchecked error is a decision made by accident. If you call a function that returns an error, you either handle it or return it wrapped with what you were doing, so the operator reading the log can act on it. `_ = err` is reserved for best-effort cleanup where nothing can be done; say so in a comment.

```go
func parseWindow(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("parse window %q: %w", s, err)
	}
	return d, nil
}
```

Wrapped with `%w` so callers use `errors.Is` and `errors.As`; never re-created with `%v` or `err.Error()`, which erases the chain. Checked by `errcheck`, `errorlint` and `nilerr` (a `return nil` on an error path is a finding, not a shortcut).

### 2. Execution is bounded: timeouts, contexts, capped retries

No operation runs without a deadline. Every downstream call carries a `context.Context` from the request, every network wait has a timeout, and retries are counted with a cap and backoff — never `for { try() }`.

```go
func fetchJSON(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
}
```

Checked by `contextcheck` (functions that drop the context they were given), `noctx` (requests built without one) and `durationcheck`.

### 3. Input is validated at trust boundaries, and request-sized work is bounded

Everything crossing from a client, a feed, a file or an upstream into the engine is parsed with limits before any allocation or regex is applied to it. A request may not make the server do unbounded work: bodies, headers, rule lists, JSON depth and iteration counts all have caps.

```go
const maxUploadBytes = 1 << 20

func decodeUpload(r *http.Request) (Upload, error) {
	if r.ContentLength > maxUploadBytes {
		return Upload{}, fmt.Errorf("upload of %d bytes exceeds %d", r.ContentLength, maxUploadBytes)
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxUploadBytes))
	dec.DisallowUnknownFields()
	var u Upload
	if err := dec.Decode(&u); err != nil {
		return Upload{}, fmt.Errorf("decode upload: %w", err)
	}
	return u, nil
}
```

Checked in part by `errchkjson` (JSON from untrusted sources flows through checked decoding) and `gosec`; the caps themselves are reviewed as part of the change.

### 4. Unit size limits

A function that fits on one screen can be reviewed on one screen. The mechanical limits, enforced by `funlen`, `cyclop` and `revive`: at most 60 lines, cyclomatic complexity at most 10, control nesting at most 4 levels, at most 5 parameters. Long table-driven tests are exempt from the size limits, not from the behaviour rules.

```go
func classify(d Decision) string {
	switch {
	case d.Blocked:
		return "block"
	case d.RateLimited:
		return "throttle"
	case d.Challenged:
		return "challenge"
	default:
		return "allow"
	}
}
```

Early returns over guard-nesting; one job per function; split rather than comment your way past a limit.

### 5. Every resource has one owner and is released on every path

Whatever opens a resource closes it — with `defer` immediately after the error check, so every return path releases it. Bodies, files, rows, transactions and tickers follow the same rule.

```go
func readPolicyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy file: %w", err)
	}
	defer f.Close()
	return io.ReadAll(f)
}
```

Checked by `bodyclose`, `sqlclosecheck`, `rowserrcheck` and `defer` misuse rules. Borrowed state is restored on every return path, and data holding secrets is wiped when the owner is done with it.

### 6. No secrets or identifying data in logs

Logs are written for the operator and read by whoever ends up with the log shipper. Credentials, tokens, cookies, request bodies and anything that identifies a visitor go through the project's redaction and hashing helpers before they reach a log line — never raw. Log the identifier and the outcome, not the secret.

```go
logger.Info("client rejected",
	"request_id", reqID,
	"reason", reason,
)
```

`gosec` blocks the mechanical cases (credentials in code and logs); the naming and redaction choices are reviewed as part of the change.

### 7. Changed behavior is tested, with a test that fails without the change

If a change matters, a test says so: it fails on the old behavior and passes on the new one. A bug fix carries the reproducing test; a bound carries the over-bound rejection test.

```go
func TestWindowRejectsUnitlessNumber(t *testing.T) {
	if _, err := parseWindow("30"); err == nil {
		t.Fatal("unitless number must be rejected, got nil error")
	}
}
```

No weakened assertions, no skipped tests, no thresholds loosened to make a flaky test quiet. A test that cannot fail is decoration.

### 8. Exported surfaces are documented

Everything exported from a package — function, type, constant, field — says what it does, its units, its bounds, and what an error means. The dashboard help text and the API reference grow from these doc comments.

```go
// MaxHeaderBytes bounds the total header bytes accepted per request.
// Requests exceeding it are rejected before header parsing completes.
const MaxHeaderBytes = 1 << 16
```

Checked by `revive` (`exported`, `package-comments`).

### 9. No dead code

Code with no caller is a liability that still has to be read, compiled and linted. Delete it; the history keeps it. Disabled experiments live behind a flag with an owner, not as commented-out blocks. Checked by `unused` and `unparam` (unused parameters are dead interfaces too).

```go
// Compliant: every helper is reachable from an exported surface or a test.
func computeDigest(pem []byte) [32]byte {
	h := sha256.Sum256(pem)
	return h
}
```

### 10. Evidence before "done"

A change is finished when the checks say so, not when the typing stops: `make lint` clean on changed lines, `make test` (and `make integration` where a database is involved) green, `go vet` silent, and for dependency changes a clean `govulncheck`. The pull request carries the commands and their outcomes; "it should work" is not evidence.

```sh
make lint
make test
```

## Exceptions

`//nolint` is a scalpel, not a blanket. A suppression must be narrow — the specific linter, on the specific statement — and carry a reason: `//nolint:gosec // G404: fixed test vector, not a credential`. Every suppression is listed in the pull request with why it is safe, and removed when the burn-down reaches the file it sits in. A bare `//nolint` with no linter or reason is itself a finding in review.

## Legacy findings and the burn-down

The strict profile reports a known backlog of findings in code written before this standard — about 2,250 at the time issue [#202](https://github.com/nextgridit-team/Aegis-WAF/issues/202) measured it. That backlog is being worked down package by package, highest risk first (request-path unchecked errors, then `nilerr`/`errorlint`, then context handling, complexity last, refactored only alongside tests). The ratchet exists so the backlog never blocks unrelated work while it shrinks: your PR is judged on your lines.

## How the checks fit together

| Check | Local | CI |
| --- | --- | --- |
| Lint, changed lines only | `make lint` | `lint` job on every PR |
| Reachable vulnerabilities | `make lint` (also runs `govulncheck`) | `govulncheck` job on every PR, plus weekly on `main` |
| Format | `make fmt` | Reported by the lint job on changed lines |
| Tests | `make test`, `make integration` | Existing workflows |

Tool versions are pinned in the workflow and in `make lint` so all three environments agree. To extend the standard, change `.golangci.yml` and this page in the same pull request.
