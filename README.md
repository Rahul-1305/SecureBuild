# SecureBuild 2.0 — Software supply-chain security review

![SecureBuild project cover](securebuild-cover.png)

SecureBuild is a local DevSecOps portfolio application that reviews selected source files before release. It combines redacted secret-pattern checks, dependency inventory, Docker and GitHub Actions hygiene rules, scoped advisory queries, and an explicit CI quality gate. It runs without paid APIs or an account.

**Portfolio project 05 · Python 3.12 · FastAPI · JavaScript · CycloneDX · SARIF · GitHub Actions**

[Project overview (PDF)](SecureBuild_Project_Overview.pdf) · [Architecture](ARCHITECTURE.md) · [Demo walkthrough](DEMO.md) · [Validation](VALIDATION.md) · [Security](SECURITY.md) · [Interview preparation](INTERVIEW_GUIDE.md)

## Why this project
Modern delivery pipelines must identify security regressions before deployment. Simply reporting a vulnerability count hides missing coverage and can expose credentials. SecureBuild preserves evidence locations without matching secret values, makes uncertainty explicit, and provides reports that can be consumed by automation.

## Features
| Capability | Implementation |
|---|---|
| Secret patterns | Private key headers, GitHub tokens, cloud access-key patterns and generic credential assignments; no matching source snippets in output |
| Dependency inventory | Exact Python requirements (PEP 508 parsing), npm v2/v3 lockfiles, deduplication, package URLs and observed locations |
| Build policies | Floating image references, missing explicit non-root user, remote ADD, Docker ARG/ENV secrets, workflow write-all, privileged triggers and unpinned action references |
| Advisory modes | Offline, deterministic **fictional** advisory fixture, optional opt-in public OSV batch lookup with validated pagination |
| Release policy | Configurable blocking threshold, time-limited exact-fingerprint exceptions, incomplete-coverage state and CLI exit codes |
| Reports | JSON, CycloneDX 1.5 inventory, SARIF 2.1.0 export and baseline diff via CLI |
| Interface | Local browser workspace with editable files, severity/search filters, dependency tab and export buttons |
| Automation | CI tests, live HTTP smoke, synthetic fixture benchmark, release-gate demo and uploaded report artifacts |

Rule findings are heuristic. This project is **not** a complete secret detector, SCA engine, SAST scanner, production security service, or proof of a secure release.

## Quick start — Windows

1. Download the repository ZIP (Code → Download ZIP), extract it, and install Python 3.12.
2. Double-click `Start_SecureBuild.bat`. First launch creates a virtual environment and installs dependencies (internet required).
3. Open **http://127.0.0.1:8005**. Keep the terminal running; Ctrl+C stops the app.
4. Choose **Risky demo**, select synthetic fixture mode and run a review. Then choose **Remediated demo** and run it again.

Alternatively, run from a terminal in the extracted directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8005
```

macOS/Linux:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8005
```

API schema: http://127.0.0.1:8005/openapi.json. The API is deliberately local and does not use externally loaded Swagger UI assets.

## CLI and CI

Scan an authorized directory (offline default):

```bash
python cli.py ./my-project --report report.json --sbom sbom.json --sarif findings.sarif
python cli.py --demo risky --mode fixture --report risky-report.json
python cli.py --demo clean --mode fixture --baseline risky-report.json --report clean-report.json
```

Output files must not already exist: SecureBuild never intentionally overwrites them. The baseline diff compares metadata-based finding fingerprints, not remediation proof. Baselines and exception files belong in trusted CI configuration.

```bash
python cli.py ./my-project --minimum medium --policy example-policy.json
python cli.py ./my-public-project --mode osv --report live-report.json
```

The optional OSV request sends names, ecosystems and versions, **not file contents**. Do not send confidential package coordinates. Fixture IDs are made up and cannot establish actual vulnerability status.

| State | Exit | Meaning |
|---|---:|---|
| FAIL | 1 | At least one blocking finding under the selected policy; incomplete reasons can coexist |
| INCOMPLETE | 2 | No blocking findings, but skipped files, unresolved inputs or advisory failure; input/I/O errors also return 2 |
| PASS_LOCAL_ONLY | 0 | No blocking findings in completed local checks; no advisory check |
| PASS_FIXTURE_ONLY | 0 | No blocking findings under synthetic demo check; not real vulnerability verification |
| PASS_SCOPED | 0 | No blocking finding after scoped local + successfully completed OSV queries; neither full graph nor security guarantee |

For scanned files, limit 200 files, 512,000 bytes/file, 4,000,000 bytes total, 20,000 lines/file and 1,000 distinct components; live OSV limits to 100 coordinates. CLI skips excluded directories, symlinks, binary/unreadable/oversized inputs and unsupported extensions. Eligible skipped files and unparsed dependency records mark a report incomplete. Scope exclusions do not mean a whole repository was covered.

### Policy exceptions
Use an exact fingerprint from a trusted reviewed report; include a review reason and ISO expiry date. Critical findings and advisory matches cannot be waived through exceptions. Threshold still determines blocking severity. An exception fingerprint is based on metadata (rule/path/line, plus advisory identity where applicable), not the matched secret; re-review exceptions after code changes. Do not use permissive thresholds as a shortcut to release approval.

### Docker (optional)
```bash
docker compose up --build
```
Open http://127.0.0.1:8005. Container configuration uses a non-root UID, dropped capabilities and read-only root filesystem; base image has a version tag rather than a verified digest for portability. Review and pin a real digest before deployment.

## Test and reproduce
```bash
python -m unittest discover -v
node --check dashboard.js
python smoke.py
python benchmark.py --report benchmark-report.json
```
Optional Chromium test: install Playwright (`python -m pip install playwright`, `python -m playwright install chromium`), then `python browser_smoke.py`. Browser binaries must be available. See actual results and limitations in [VALIDATION.md](VALIDATION.md).

## Repository guide
| Files | Purpose |
|---|---|
| app.py, dashboard.* | FastAPI web/API and editable review UI |
| scanner.py, engine.py | Bounded source and dependency analysis, rules, gate, exports |
| advisory.py, demos.py | Public OSV client and synthetic scenarios |
| cli.py, example-policy.json | CI-facing scan, policy, baseline and reports |
| test_securebuild.py, smoke.py, browser_smoke.py | Unit, API, live-server and optional browser validation |
| benchmark.py, benchmark-report.json | Reproducible synthetic fixture benchmark |
| sample-risky-report.json, sample-clean-report.json, sample-sbom.json, sample.sarif.json | Redacted generated examples |
| Dockerfile, compose.yaml, .github/workflows/ci.yml | Local container and automated quality checks |

## Specs and further learning
- [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/)
- [CycloneDX specification](https://cyclonedx.org/specification/overview/)
- [SARIF support in GitHub](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
- [OWASP Software Component Verification Standard](https://owasp.org/www-project-software-component-verification-standard/)

Exports follow the relevant format structure; full external schema validation and GitHub code-scanning ingestion were not verified. Live OSV and Docker are optional, not required for the local walkthrough.

## Portfolio bullet
Built a scoped DevSecOps release-review application with a FastAPI dashboard, redacted rule findings, package inventory, CycloneDX/SARIF reports, configurable policy and automated CI gates; validated 71 automated tests and 12 deterministic fixture cases (600 repeated file scans). Practice operating and extending it before representing the work in interviews.
