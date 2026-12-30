# Architecture and decisions

```mermaid
flowchart LR
  UI[Local dashboard] --> API[Bounded FastAPI request]
  CLI[Local CLI] --> INPUT[Bounded file collection]
  API --> SCAN[Scanner]
  INPUT --> SCAN
  SCAN --> RULES[Redacted rule findings]
  SCAN --> INVENTORY[Observed package coordinates]
  INVENTORY --> MODE{Advisory mode}
  MODE -->|Offline| POLICY[Policy evaluation]
  MODE -->|Synthetic fixture| POLICY
  MODE -->|Explicit OSV| OSV[Public querybatch]
  OSV --> POLICY
  RULES --> POLICY
  INVENTORY --> EXPORT[JSON / CycloneDX / SARIF]
  POLICY --> EXPORT
  POLICY --> GATE[Release gate and exit code]
```

## Data flow
- API streams a bounded JSON body before parsing. File payload must be a normalized relative path mapping to UTF-8 text. No execution, extraction or filesystem writes are performed by the API.
- CLI reads selected extensions and fixed dependency/build names under an authorized directory, skips symlinks and excluded directories, validates bounded reads, and writes reports only to fresh explicit filenames.
- Scanner applies heuristic, line-based rules, parses exact Python requirement records with packaging and npm lockfile v2/v3 entries, deduplicates components by package URL. Unsupported or dynamic dependency records mark inventory incomplete.
- Advisory mode is explicit: offline never requests advisories, fixture uses a static fictional mapping, OSV uses a fixed HTTPS endpoint with bounded timeout, no redirects, validated result count and up to four batch-page rounds.
- Findings carry a rule ID, severity, path, line, recommendation and stable metadata fingerprint; no matched source excerpt. Advisory matches include sanitized ID and package coordinate.
- Policy adds a blocking flag under selected severity threshold. Exceptions match exact fingerprints, need a reason and date, and cannot waive critical or advisory-match findings. No exception reason is copied into reports.
- Gate precedence: FAIL with blocking findings, otherwise INCOMPLETE if incomplete reasons, otherwise mode-qualified pass. This keeps missing evidence visible even when there is a blocker.
- Output: inventory and SARIF structures independent of provider; baseline diff uses set difference of fingerprints.

## Tradeoffs and boundaries
- Source scanning is regex/heuristic and line-based, not language AST/taint analysis. Multiline obfuscation, unknown credential formats and runtime behavior may be missed. Some matches are false positives.
- Exact Python requirements are observed coordinates, not resolution of transitive dependencies; environment markers are over-approximated. npm links/workspaces are not resolved. No software provenance attestation, signing or dependency graph.
- Docker check detects explicit final-stage USER, not image filesystem or inherited runtime user. An image tag is mutable; a digest is not automatically trustworthy.
- Workflow checks are textual; the scanner does not parse YAML semantics or prove exploitability. It flags all unpinned external actions, including trusted official ones.
- OSV results in batch responses are identifiers rather than an exploitability or CVSS assessment. High is an internal gate policy label for matches; it is not an advisory severity score. Failed or truncated lookup never creates a pass.
- Fingerprints intentionally avoid secret bytes, which prevents credential leakage through hash dictionaries but means findings on same rule/path/line may share a fingerprint across edits. Treat exceptions as short-lived, reviewed policy.
- Source and results live in memory. Browser may hold input while a page is open; there is no durable audit store. Localhost is not a multi-user isolation boundary.
- Use mature scanners and signed, reviewed policy in production, with authentication, authorization, resource quotas, sandboxed file handling, immutable logs and validated exports.
