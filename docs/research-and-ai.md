# Research intelligence and AI assistance

Both are optional. Neither runs during a scan, neither produces findings, and neither can change
scope or send traffic to a target.

## Research intelligence

Public vulnerability research is ingested as attributed reference material.

| Source key | What it is | Status |
| --- | --- | --- |
| `github-advisories` | GitHub Global Security Advisories REST API (reviewed advisories) | implemented; tested against recorded fixtures and with one live unauthenticated sync (5 advisories, 2026-11-16). Unauthenticated callers get 60 requests/hour per address, so set a token (`config.token_env`) for regular use |
| `local-export` | A JSON export you supply (for example your own HackerOne or Bugcrowd export) | implemented; requires an explicit authorisation acknowledgement before the first sync |
| HackerOne Hacktivity, Bugcrowd CrowdStream, GitHub releases, OWASP resources | | **no connector**. Use `local-export` with an export you are entitled to |

What is stored: a short summary, identifiers (CVE, GHSA, CWE), an OWASP API Top 10 mapping derived
from the CWEs and keywords, affected versions, remediation, source URL, attribution, licence and a
content hash. Full reports are not republished. Entries are de-duplicated by CVE, then GHSA, then
the source's own id. Search uses a PostgreSQL full-text index (substring match on SQLite).

Nothing ingested is executed. Proof-of-concept text is stored as text only, and there is no path
from a research entry to a test: the test catalogue does not exist (see
[future-security-testing.md](future-security-testing.md)).

```bash
uv run apisec research sources
uv run apisec research sync github-advisories --limit 50
uv run apisec research sync local-export --path ./export.json --acknowledge
uv run apisec research search "idor" --owasp API1:2023
```

REST: `GET /api/v1/research/sources`, `PUT /api/v1/research/sources/{key}`,
`POST /api/v1/research/sources/{key}/sync` (administrator), `GET /api/v1/research/knowledge`.

Not built: embeddings/similarity search, trend analysis, disclosure alerts, the test-proposal review
queue, and a dashboard page for research (it is reachable through the API and CLI only).

## AI providers

| Kind | Transport | Default endpoint | Verified against |
| --- | --- | --- | --- |
| `anthropic` | official `anthropic` SDK (`uv sync --extra ai`) | SDK default | the real SDK (2.8.0) driving a mocked HTTP transport: request shape, structured output, error mapping. **No live call was made** (no API key on the build machine) |
| `openai_compatible` | HTTP `POST /chat/completions` | none (set `base_url`) | mocked HTTP only |
| `openrouter` | same | `https://openrouter.ai/api/v1` | mocked HTTP only |
| `lmstudio` | same | `http://127.0.0.1:1234/v1` | mocked HTTP only |
| `ollama` | HTTP `POST /api/chat` | `http://127.0.0.1:11434` | mocked HTTP only |

Run `apisec ai health <key>` after configuring a provider; that is the first real call it makes.

```bash
export ANTHROPIC_API_KEY=...                       # the key stays in the environment
uv run apisec ai provider-set claude --kind anthropic --key-env ANTHROPIC_API_KEY \
    --price-in <usd-per-million-input-tokens> --price-out <usd-per-million-output-tokens>
uv run apisec ai provider-set local --kind ollama --model llama3 --priority 200   # fallback
uv run apisec ai health claude
uv run apisec ai analyze-endpoints shop
uv run apisec ai reviews --project shop
uv run apisec ai decide <suggestion-id> --project shop --accept
uv run apisec ai usage
```

Providers are tried in ascending `priority`; a provider that errors (after one retry for timeouts,
429 and 5xx) or returns unusable output is skipped and the next one is tried. The Claude adapter
defaults to `claude-opus-5-5` with adaptive thinking; pass `--model` to choose another model and set
the option `thinking: off` (REST `config`) for a model that does not support it.

Cost is computed from the prices you configure. No price table is built in, so cost is recorded as
0 until you set `price_in_per_mtok` / `price_out_per_mtok`.

### Tasks

| Task | Status | Sends | Stores |
| --- | --- | --- | --- |
| `endpoint_analysis` | available | up to 200 endpoints: method, host, path template, API type, classification, validation state, parameter **names** | a suggestion grouping endpoints into resources |
| `research_extraction` | available (administrator) | one research entry's summary, identifiers and reference URLs | a suggestion with root cause, preconditions, impact, remediation and citations |
| `finding_triage`, `remediation_explanation`, `test_plan_suggestions` | **unavailable** | | security testing is not implemented, so there is nothing to triage |
| `report_drafting`, `analyst_chat` | **not implemented** | | |

### Controls

- **Opt-out.** `PUT /api/v1/projects/{id}/ai/opt-out` (project admin). An opted-out project's data
  is never sent; the request is refused before any provider is contacted.
- **Minimal context.** Tasks build their own context from metadata. Parameter values, headers,
  bodies, credentials and evidence are never included.
- **Redaction.** The context then passes through the same redactor as evidence (credentials, tokens,
  keys, e-mail addresses, card numbers). Redaction counts are recorded per call.
- **Untrusted data.** Context is delivered inside an `<untrusted_data>` envelope that the data
  cannot close, under a system policy that says to treat it as data. This lowers the chance that
  text in an advisory or an endpoint path steers the model; it does not make injection impossible,
  which is why the next three controls exist.
- **No tools.** Providers are given no tools and APIsec never acts on model text. A model cannot
  change scope, start a scan, send a request or run a command.
- **Validated output.** Output must be JSON, match the task's schema, and reference only what it
  was given (endpoint refs that were sent; citation URLs that were supplied). Anything else is
  rejected and recorded as `invalid_output`. Accepted output is redacted again before storage.
- **Suggestions only.** Output is stored as a suggestion labelled as model-generated. A person
  accepts or rejects it. Accepting a research extraction fills empty descriptive fields on that
  entry; it never creates a finding or a test.
- **Accounting.** Every attempt, including failures, records provider, model, task, actor, tokens,
  cost, duration and redaction counts (`GET /api/v1/ai/usage`, administrator), and an audit event.
- **Credentials.** A provider stores the *name* of an environment variable. Key values are never
  accepted, stored or returned. Provider URLs must be https, or http to a local or private address;
  link-local (metadata) addresses are refused and redirects are not followed.

### Deployment note

In the Compose stack the API container has no outbound network access by design, so AI and research
calls made through the API fail there unless the provider is reachable on the internal network (for
example an Ollama container you attach to it). Run `apisec ai …` and `apisec research sync` from a
host or container that has egress and the same database settings, or attach a provider locally.
This path was not exercised in the Compose smoke test.

Not built: a dashboard page for AI (API and CLI only), streaming, embeddings, per-project spend
limits.
