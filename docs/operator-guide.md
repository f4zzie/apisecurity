# Operator guide

**Security testing: NOT IMPLEMENTED / NOT RUN.** APIsec currently performs reconnaissance only.
A completed scan tells you what endpoints exist and how they were found. It does not tell you
whether they are secure.

## Workflow

1. **Create a project** and **record authorisation** (who authorised testing, of what, until
   when). No scan can be planned without it.
2. **Define scope.** Add include rules (`domain`, `wildcard`, `cidr`, `url_prefix`) and any
   exclusions. Exclusions always win. Default ports are 80 and 443; name others explicitly.
3. **Add targets** (base URLs). Each must fall inside the scope.
4. **Preview** the scope. It shows what would be allowed or blocked and sends nothing.
5. **Upload documents** you already have (OpenAPI, Postman, HAR, Burp, Caido, mitmproxy, GraphQL
   schema, `.proto`). They are parsed, never executed.
6. **Plan and start a scan** with a profile.
7. **Read the results**: endpoint inventory, provenance per endpoint, coverage, limitations.
8. **Generate reports** (JSON, CSV, HTML, SARIF, PDF).

The same steps work from the dashboard, the REST API ([api/reference.md](api/reference.md)) and
the CLI ([cli-reference.md](cli-reference.md)).

## Profiles

| Profile | Contacts the target | What it does |
| --- | --- | --- |
| `passive` | no | Public datasets and uploaded documents only |
| `standard` | yes | Passive sources, crawling, probing, JavaScript analysis, validation |
| `comprehensive` | yes | Standard plus headless browser and more JavaScript analysers. Guessing tools (`ffuf`, `feroxbuster`, `arjun`) only when you enable them by name |
| `authenticated` | yes | Crawling and validation as configured synthetic identities |
| `security` | yes | **Reserved.** Runs discovery and validation only; no tests exist |
| `custom` | as configured | Only the stages and adapters you name |

Every profile has a finite request budget and rate limits. "Comprehensive" never means unlimited.

An identity's credential is either stored encrypted or named as `env:VARIABLE`, which must be set where the
scan runs (in Compose, the worker). `APISEC_*` variables and variables that hold a credential of the
installation's AI providers or research sources are refused, when the identity is saved and again when a
scan starts.

## Reading the inventory

- **Origin** (`source_classification`) — how the endpoint became known: `observed` in live
  traffic or content, `spec_defined`, `historical` (archives), `javascript_reference`, `guessed`.
- **Validation** — `live` and `auth_required` mean the target answered in a way that differs from
  its catch-all behaviour. `not_found`, `wildcard_suspected`, `method_not_allowed`, `unvalidated`
  and `error` mean it was not confirmed. State-changing methods are never probed, so they stay
  `unvalidated`. The validator's answer is recorded for each scan, including 404, so a later scan can show
  the change.
- **Confidence** is a number with listed reasons. It never replaces the origin.
- **Provenance** lists every observation with its source, time and the raw event behind it.
- **Authentication** sums up the recorded evidence:

| Class | Meaning |
| --- | --- |
| `observed_required` | A request without credentials was refused (401 or 403) |
| `declared_but_open` | A specification or capture shows authentication, but a request without credentials got a 2xx response. Someone should check which is right |
| `declared` | A specification or capture shows authentication; no request confirmed it |
| `open` | A request without credentials got a 2xx response, and nothing declares authentication |
| `unknown` | Nothing recorded says |

An operation that the specification documents as public does not count as showing authentication.

## Analysing the inventory

These dashboard pages work on stored records and send nothing.

- **Structure** groups endpoints by host and resource. Dashed lines join resources that use the same
  identifier name, which is a naming match and not proof that they are related.
- **Changes, Timeline** shows what each scan saw first and where a validator status changed.
- **Changes, Compare scans** lists what one scan saw and another did not. "Not seen again" does not mean
  removed, and the page warns when the profiles or configurations differ.
- **Changes, Specification drift** compares the inventory with an imported OpenAPI document:
  undocumented endpoints and parameters, operations only the document has, and authentication that
  differs. State-changing operations are never probed, so they usually appear as "only in the document".
- **Coverage map** shows which endpoints each OWASP API Top 10 category would concern, judged by names
  and structure. API10 stays unknown, because an inventory does not show which third-party APIs a service
  uses. Every category is marked **not tested**, and a match is not a sign of a weakness.
- **Analyst** answers questions from these records; see [research-and-ai.md](research-and-ai.md).

## Reports and their limits

All formats are rendered from the same stored data and carry the statement above.

- **JSON** is the complete document (`report_schema_version` 1.0).
- **CSV** is the endpoint inventory, one row per endpoint. Cells that would be read as formulas
  by a spreadsheet are prefixed with `'`.
- **HTML** is self-contained, with no scripts.
- **SARIF 2.1.0** has an empty `results` array by design: SARIF results are findings, and none
  exist. The inventory and limitations are in `runs[0].properties` and the invocation's
  notifications, so a consumer can see why there are no results.
- **PDF** is a compact summary; the endpoint table is capped at 2,000 rows and non-Latin-1
  characters are replaced.

Coverage numbers describe discovery (sources, validated endpoints, request budget). They are not
a measure of security assessment depth. `confirmed_security_findings` is `null`, not zero.

## Integrations

`apisec tools verify` (or the Integrations page) shows which adapters are installed.
[integrations/verification-matrix.md](integrations/verification-matrix.md) records which were
actually executed and parsed successfully, generated by `scripts/verify_integrations.py`.

- A missing tool is recorded as `unavailable` and the scan continues.
- Tools that guess routes or parameters, tools that cannot be proxied, and port scanners are off
  until you enable them explicitly; port scanners also need the project's separate network-scan
  authorisation.
- `zap`, `schemathesis`, `restler`, `gitleaks`, `semgrep` and `trufflehog` have adapter code but
  are **not registered**: they produce findings, and findings are deferred.
- OWASP Amass and Nuclei are excluded by policy and cannot be configured.

## Roles

| Role | Can |
| --- | --- |
| viewer | read inventory, scans, coverage, reports |
| analyst | + plan/start/cancel/resume scans, upload imports, generate reports, use the AI analyst |
| admin | + targets, scope rules, identities, authorisation, members, audit log, AI opt-out and model usage |
| owner | + permit private ranges, delete the project |

Administrators (`superuser`) manage users, AI providers and research sources, and see every project.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `authorization_not_acknowledged` when planning | Record the project's authorisation first |
| Target shows `blocked_address` in the preview | It resolves to a private or loopback address. Permit the lab range explicitly (owner) if that is intended |
| Scan stays `queued` | No worker is consuming the queue. With Redis, start `apisec-worker`; without Redis, the API must run with the embedded worker (`APISEC_EMBEDDED_WORKER=auto`) |
| Scan `failed` with "worker stopped responding" | The scheduler found no heartbeat for 15 minutes. Resume the scan; completed stages are not repeated |
| Adapter `unavailable` | Tool not installed, or a different program has the same name. `apisec tools verify` gives the reason |
| Limitation "ran without network isolation" | bubblewrap or `apisec-goworker` is missing, or user namespaces are disabled (typical in containers) |
| External tool finds nothing over HTTPS | A path-level exclusion exists for that host, so the proxy refuses TLS tunnels to it |
| `tool_egress=isolated` errors | You required isolation and the host cannot provide it. Install bubblewrap or set `auto` |
| "the outbound proxy did not connect to this host" | The AI provider's host is not in `APISEC_OUTBOUND_ALLOW_HOSTS`, or its name does not resolve to a public address. Add it to `.env` and recreate the `outbound` service |
| AI provider shows "credential missing" | The variable it names is not set for the API process. In Compose, set it in `.env` and recreate the `api` service |
| "holds a credential of this installation" | A test identity names a variable that an AI provider or research source uses. Give the identity its own variable |
| AI provider answers "not with the JSON it was asked for" | Choose a weaker structured output mode for it |
| Report download 404 | The report belongs to another project, or the object store was reset |
| "stored secret cannot be decrypted" | `APISEC_SECRET_KEY` changed. Restore the key or re-enter the identities |
| Login refused after several attempts | Per-account throttle; wait five minutes |
