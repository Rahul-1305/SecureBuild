# Validation report — 2026-12-30

| Check | Observed result |
|---|---|
| Python 3.12 test suite | 71/71 passed locally |
| JavaScript syntax | node --check dashboard.js passed |
| Live Uvicorn HTTP smoke | Passed: health, dashboard asset, risky and clean demo scans, redaction and structured output |
| Synthetic fixture benchmark | 12 purpose-built cases × 50 repetitions = 600 file scans; 400 expected positive rule occurrences detected, 0 false-positive and 0 false-negative rule occurrences on this fixture set |
| OSV response contract | Mock tests: coordinates only, result count, pagination, invalid response and failure gate |
| GitHub Actions | Workflow included; live run status shown in repository Actions |
| Actual OSV API | Not tested; public network access is restricted in build environment |
| Docker | Config provided, not executed locally |
| Chromium | Optional smoke script included; local browser launch could not run because Chromium executable is missing. No end-to-end visual/UI claim. |
| External SBOM/SARIF validation | Structure verified by tests; official schema validation and GitHub ingestion not tested |

See benchmark-report.json for exact timing, fixture counts and limitations. The 12 designed cases are not representative of real repositories. Repeating them measures deterministic processing, not 600 independent accuracy cases. No real-world security accuracy, production throughput, compliance or coverage is asserted.

Reproduce with `python -m unittest discover -v`, `node --check dashboard.js`, `python smoke.py`, and `python benchmark.py`.
