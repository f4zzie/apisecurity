# Sample reports

These files are real output, not mock-ups. `scripts/generate_sample_reports.py` starts the bundled loopback lab (`tests/vulnerable-labs/minilab`), runs the standard reconnaissance profile against it with an OpenAPI import, and exports the scan:

| File | Format |
|---|---|
| [minilab-report.html](minilab-report.html) | Human-readable report |
| [minilab-report.json](minilab-report.json) | Full machine-readable report |
| [minilab-report.csv](minilab-report.csv) | Endpoint inventory |
| [minilab-report.sarif](minilab-report.sarif) | SARIF 2.1.0 for code-scanning tools |

What they show: 19 endpoints from five sources (OpenAPI import, two crawlers, JavaScript analysis and the Go probe), their validation state and provenance, and the coverage summary. Optional third-party tools were not installed when these were generated, and each report says so in its limitations.

What they do not show: vulnerabilities. Security testing is not implemented, so every report says "Security testing: NOT IMPLEMENTED / NOT RUN" and contains no findings. The lab's deliberate flaws are not detected by this version.

The target is `127.0.0.1` on a random port, and the scan ID and timestamps change each run. To regenerate:

```bash
(cd workers/go && CGO_ENABLED=0 go build -trimpath -o bin/apisec-goworker ./cmd/apisec-goworker)
uv run python scripts/generate_sample_reports.py
```
