# Five-minute demonstration

1. Launch the application and open http://127.0.0.1:8005.
2. Load **Risky demo**, leave High as the threshold and Synthetic fixture as the advisory mode. The demo contains fictional package names and a deliberately synthetic credential string, plus Docker/workflow policy issues. Click Run security review.
3. Expect FAIL with 10 findings (4 high, 6 medium), two observed components and two fictional advisory matches. The unpinned dependency creates an incomplete-coverage note even though FAIL takes priority.
4. Filter by high, use the file/line information to locate issues, and show that reports do not contain the credential value. Switch to Dependencies to inspect package URLs.
5. Export JSON, CycloneDX SBOM and SARIF. Compare the file contents against sample generated artifacts.
6. Load **Remediated demo** and run in fixture mode. Expect PASS_FIXTURE_ONLY, 0 findings and 2 components. The fictional version bump and fake digest are test data, not recommended production versions or a real image.
7. Change one requirement to an unpinned range and run in Offline mode; expect INCOMPLETE if there are no blockers.
8. Optional CLI baseline demonstration:
   ```bash
   python cli.py --demo risky --mode fixture --report before.json
   python cli.py --demo clean --mode fixture --baseline before.json --report after.json
   ```
   The first command returns 1 intentionally. Inspect baseline_diff in after.json. Do not reuse existing output names.
9. Run the unit tests and fixture benchmark; explain why fixture precision/recall cannot be generalized to real projects.

Live advisory mode is optional and not needed for this walkthrough. Never submit actual credentials, private source, or private dependency coordinates to third-party services.
