<p align="center">
  <img src="site/logo.svg" width="72" height="72" alt="Legatus" />
</p>

<h1 align="center">Legatus</h1>

<p align="center">
  <strong>Every report on one local page.</strong><br />
  Collect agent-report/v1 files from across the ecosystem and render one offline HTML page with provenance for every input.
</p>

<p align="center">
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#working-commands">Commands</a> ·
  <a href="docs/demo.md">Demo</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a> ·
  <a href="https://catena.fyi/legatus/">Tier 0 · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

**Legatus** (`github.com/WillBeebe/legatus`) is an experimental, standalone Go 1.26 library and CLI that provides an offline local operator console for the WillBeebe agent ecosystem.

It ingests one or more JSON reports conforming to the shared `agent-report/v1` schema, records input provenance (source paths, SHA-256 digests, byte sizes, ingestion timestamps), detects exact and conflicting duplicate reports, isolates malformed or invalid inputs without hiding healthy reports, and renders a single-file, light, responsive, accessible HTML dashboard using Go's `html/template`.

## Design & Security Guarantees

- **Zero external dependencies**: Pure Go standard library only; works completely offline.
- **Zero network calls & zero external assets**: Generated dashboards embed all CSS and local filter JS inline with no external fonts, scripts, stylesheets, or images.
- **Contextual `html/template` escaping**: Zero `template.HTML`, `template.JS`, `template.CSS`, `template.URL`, or raw HTML interpolation anywhere in the codebase.
- **Strict Content-Security-Policy**: Emits `<meta http-equiv="Content-Security-Policy">` with `default-src 'none'`, `base-uri 'none'`, `form-action 'none'`, and exact SHA-256 hashes computed over the static `<style>` and `<script>` blocks (verified to contain zero template expressions).
- **Safe local filtering**: The embedded client-side filter operates exclusively via `data-*` attributes, `hidden`, `aria-pressed`, and `textContent` (zero `innerHTML`, `outerHTML`, `eval`, or `document.write`). All reports, provenance metadata, and expandable `<details>` evidence panels remain accessible even with JavaScript disabled.
- **Defensive ingestion & file isolation**:
  - Scans directories using Go's `os.OpenRoot` confinement and `Lstat` + `O_NOFOLLOW`/`O_NONBLOCK` + `fstat` verification, accepting regular files only and rejecting symlinks, FIFOs, sockets, and devices without opening them or leaking target excerpts.
  - Enforces a default 10 MiB per-input size guard, strict UTF-8 & surrogate validation, recursive duplicate JSON object key rejection (including case-variant top-level envelope keys), maximum JSON nesting depth (default 32), trailing-token rejection, and bounded formatted JSON evidence with automatic compact fallback (skipped entirely during `validate`).
  - Rejects aliases between `-out`, `-self-report`, `-dir`, and collected inputs (as well as symlink/directory output targets) before writing anything, and writes output files atomically with restrictive owner-only `0600` permissions.

## Shared Report Schema (`agent-report/v1`)

Every report file ingested (and emitted by `legatus demo` or `-self-report`) conforms to:

```json
{
  "schema": "agent-report/v1",
  "project": "legatus",
  "status": "ok",
  "summary": "Human-readable sentence describing the outcome.",
  "result": {
    "key": "arbitrary JSON object with structured evidence"
  }
}
```

- `schema`: must equal `"agent-report/v1"`.
- `project`: required non-empty string.
- `status`: must be one of `"ok"`, `"attention"`, or `"error"`.
- `summary`: required non-empty string.
- `result`: required JSON object (`{...}`).

## Working Commands

### 1. Offline Self-Demo (emits one `agent-report/v1` JSON object to stdout)

```bash
go run ./cmd/legatus demo
```

The demo runs entirely in memory against built-in synthetic fixtures (covering `ok`, `attention`, `error`, duplicate project collision, untrusted XSS payloads, and an invalid input), verifies HTML escaping on the rendered dashboard, and outputs Legatus's own valid `agent-report/v1` JSON report.

### 2. Render a Standalone HTML Dashboard from Synthetic Fixtures

```bash
go run ./cmd/legatus render -out /tmp/legatus-dashboard.html fixtures/*.json
```

Or scan a directory (lexically sorted `*.json`), apply a deduplication policy, set a custom title, and emit Legatus's own `agent-report/v1` self-report:

```bash
go run ./cmd/legatus render \
  -out /tmp/legatus-dashboard.html \
  -dir fixtures \
  -title "Ecosystem Local Snapshot" \
  -dedupe keep \
  -self-report /tmp/legatus-self-report.json
```

Pipe `legatus demo` output directly back into `legatus render` via `-stdin`:

```bash
go run ./cmd/legatus demo | go run ./cmd/legatus render -out /tmp/legatus-self.html -stdin
```

Render an empty-state dashboard (zero inputs):

```bash
go run ./cmd/legatus render -out /tmp/legatus-empty.html
```

Fail non-zero without writing HTML if any input is invalid (`-strict`):

```bash
go run ./cmd/legatus render -strict -out /tmp/legatus-strict.html fixtures/*.json
```

### 3. Validate Reports from the CLI

Validate reports and emit an `agent-report/v1` JSON summary (exits `0` when all inputs are valid, `1` when invalid or unreadable, `2` on usage errors):

```bash
go run ./cmd/legatus validate fixtures/01-nexum-ok.json
```

Validate with human-readable text output and reject duplicates:

```bash
go run ./cmd/legatus validate -format text -no-duplicates fixtures/*.json
```

### 4. Run Tests and Static Checks

```bash
go test ./...
go vet ./...
```

## Library Usage

```go
package main

import (
	"log"

	"github.com/WillBeebe/legatus"
)

func main() {
	files, err := legatus.CollectDirJSONFiles("fixtures")
	if err != nil {
		log.Fatal(err)
	}
	data := legatus.IngestFiles(files, legatus.Options{
		Title:  "My Local Operator Console",
		Dedupe: legatus.DedupeKeep,
	})
	if _, err := legatus.RenderHTMLFile("/tmp/dashboard.html", data); err != nil {
		log.Fatal(err)
	}
}
```

## Current Limits (Milestone 1)

Legatus Milestone 1 is intentionally scoped as an offline static snapshot renderer:

- **No live daemon or HTTP server**: Dashboards are generated on demand to static HTML files; there is no background watcher, WebSocket feed, or live reload.
- **No cryptographic signature verification**: Legatus computes local raw and canonical SHA-256 hashes for provenance and duplicate detection, but does not verify Ed25519/Nexum signatures or trust roots on upstream reports yet.
- **Single-document JSON files only**: Each file (or `-stdin`) is parsed as one `agent-report/v1` JSON object; JSON arrays and NDJSON streams are intentionally rejected as invalid inputs.
- **Fixed size guard**: Individual inputs larger than 10 MiB (`DefaultMaxInputBytes`) are rejected with `too_large` to prevent memory exhaustion on untrusted inputs.
- **Local client-side filtering only**: Filtering searches pre-indexed text attributes in the browser; complex query languages, pagination, and historical diffing across runs are not yet implemented.
- **No persistence or state store**: Legatus does not maintain a database of previous runs or trend timelines.

## Integration Roadmap (Planned Future Work)

The following integrations are **not yet implemented** in Milestone 1 and represent planned next phases for the WillBeebe ecosystem:

1. **Nexum v3 Proof & WorkReport Verification**: Ingest signed `nexum/v3` `WorkReport`, `EvidenceManifest`, and `ChildSwarmProofRollup` bundles directly, verifying cryptographic signatures, SHA-256 artifact digests, and witness quorum status inside the console.
2. **Nectere Swarm & Two-Plane Board Snapshots**: Render live or exported Nectere swarm snapshots combining Two-Plane Board commitments, typed Blackboard contracts/hazards, active `TaskLease` ownership, and Accord tallies alongside per-project `agent-report/v1` outputs.
3. **Comlink v3 Federated Multi-Host Rollups**: Aggregate signed status bundles across cross-host Comlink v3 peers with host-attributed provenance, peer trust status, and federation lag indicators while preserving offline verifiable snapshot export.
4. **Cross-Project Artifact Linking**: Link operator diagnostics directly to local outputs from sibling ecosystem milestones (Nexum appeals, `speculum` reproduction attestations, `vestigium` audit trails, `concordia` policy reconciliations, and `probatio` invariant checks).

## Ecosystem

[Run the local demo](docs/demo.md) to display reports from all nine projects in one dashboard.

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

## Website

The static site for Legatus lives in [site/](site/) and has no dependencies. Check it with `python3 site/build.py --check`, or run `python3 site/build.py` and serve `site/dist`. For a standalone Vercel build, set the root directory to `site`. The Catena route opens the collection entry instead.
