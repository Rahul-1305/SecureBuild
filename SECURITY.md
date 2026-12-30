# Security and responsible use

Use SecureBuild only on code you own or are authorized to review. The API is for a trusted local workstation, not a public service. It never executes reviewed content, does not fetch URLs embedded in it, and does not automatically install or update scanned dependencies.

- Offline and fixture modes do not send scan data externally; optional OSV mode sends package name, version and ecosystem to the fixed public OSV endpoint. The UI asks before live lookup. Do not query private package coordinates.
- Findings do not contain matched secret text, but metadata paths and package names are included. Treat reports as potentially confidential. Name files responsibly; avoid embedding secrets in paths or package names. No claim of complete redaction of arbitrary metadata.
- No credentials are needed. If a real credential is discovered, revoke/rotate it promptly, remove it from exposed history using approved processes, and review access logs; removal alone is insufficient.
- Bounds reduce resource usage but do not provide authenticated quotas or adversarial isolation. CLI avoids symlinks during traversal, but concurrent filesystem changes are outside the threat model. Review local input and output paths and trusted policy files.
- Fixtures are fictional; no production vulnerabilities or real credentials are represented.
- Advisory matches use an internal high severity for gate decisions. They are not exploitability assessments or CVSS scores.
- No vulnerability disclosure email has been configured. Use a private contact route with the repository owner rather than posting sensitive material in a public issue.
- Production improvements: validated SBOM in CI, mature secret/SCA/SAST tools, signed policies, real image digest pinning, least-privilege GitHub permissions, authenticated service boundaries, and secure retention.
