# Interview preparation

**30-second explanation:** SecureBuild reviews selected source and dependency files before release. It emits redacted findings, an observed CycloneDX inventory, SARIF and a policy-driven gate. The dashboard shows which results block a release and whether coverage is incomplete. It includes offline and fictional fixtures plus opt-in OSV lookup.

| Question | Talking points |
|---|---|
| What is DevSecOps? | Integrate security review into the delivery lifecycle rather than treating it as a post-deployment activity. |
| What is an SBOM? | Machine-readable component inventory; observed pinned coordinates here, not necessarily all transitive dependencies or build provenance. |
| Why no secret snippets? | Reports can be uploaded to CI; never echo matched credentials. Metadata still requires care. |
| Why distinguish incomplete and pass? | Unresolved version, skipped file or advisory outage means absence of evidence, not evidence of absence. |
| How do fingerprints work? | Hash rule/path/line/subject metadata. Deterministic and secret-free, but same-line edits require re-review. |
| What is SARIF? | Structured static-analysis result interchange; this implementation exports SARIF 2.1.0 structure, no code scanning ingestion verified. |
| Why OSV batching? | Map advisory IDs to package coordinates; handle pagination and validate counts. Don't equate advisory match to exploitability. |
| Why explicit non-root final-stage USER? | Least privilege signal, not proof of container hardening; inherited config/runtime override may differ. |
| How would you scale? | Isolate workers, cap concurrency, use durable queues and result storage, signed policies, dependency resolution and mature scanners. |
| What did tests show? | 71 regression tests passed, HTTP smoke passed, 12 hand-designed fixture cases repeated 50 times. No claim of real-world accuracy. |

## Personal learning tasks
- Run both demos and explain FAIL vs INCOMPLETE without reading notes.
- Add a new harmless fixture and rule test; record a real commit.
- Compare with a mature scanner on an authorized synthetic repository; discuss missed cases and false positives.
- Perform a real OSV test using public non-confidential coordinates and record the date; do not claim it was checked before actually doing so.
- Validate exports using official schemas; consider a proper JSON/YAML parser for policies and a real dependency graph.
