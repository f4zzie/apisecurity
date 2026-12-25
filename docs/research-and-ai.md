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
content hash. Full reports are not stored. Entries are de-duplicated by CVE, then GHSA, then
the source's own id. Search uses a PostgreSQL full-text index (substring match on SQLite).

Nothing ingested is executed, and there is no path from a research entry to a test: the test catalogue does not exist (see
[future-security-testing.md](future-security-testing.md)).

```bash
uv run apisec research sources
uv run apisec research sync github-advisories --limit 50
uv run apisec research sync local-export --path ./export.json --acknowledge
uv run apisec research search "idor" --owasp API1:2023
```

The dashboard's Research page has the same library with filters for severity, OWASP category, CWE and
technology, the sources with their sync history, and the source, licence and fetch time behind each
entry. An administrator can also **upload an export** there (`POST /api/v1/research/import`), after
confirming that you may hold the material. The file is a JSON list of reports, or an object that holds
the list, or one report, under `reports` or `data`. Reports without an id or a title are skipped. A file
with more than 5,000 reports is refused; split it. `research sync local-export` reads the same format from
a path on the server, but only the first 50 reports, or up to 100 with `--limit`.

What an import keeps is the title, a summary of up to 600 characters, identifiers, severity, link, date
and attribution. The report body (`vulnerability_information`) is searched for CVE, GHSA and CWE numbers
and then dropped. Code blocks, command lines and raw requests are cut from the summary, and recognised
secrets are removed from title and summary. All of this works on patterns and is **not a guarantee**: read
an export before you upload it. Every signed-in user can read the resulting entries.

REST: `/api/v1/research/…` (see [api/reference.md](api/reference.md)). Reading is open to every
signed-in user; configuring, syncing, importing and indexing are for administrators.

### Search by meaning

Off until an enabled AI provider names an `embedding_model` and an administrator indexes the library
(Research, Sources and imports). Indexing sends each entry's title, summary, CWEs and technologies to
that provider; a search, open to every signed-in user, sends the query. Both texts pass through the
redactor first, and both are recorded as model calls.

Entries that came from an import are **private**: they are never sent to a remote embedding provider, so
search by meaning does not find them there, and the page says how many were held back. A provider counts
as local when its base URL is `localhost`, a single-word host name or a loopback or private address. An
import that matches an entry from a public source by CVE or GHSA is recorded as another source of it and
adds nothing to its text, severity, identifiers or links. If the public entry had no summary, it takes the
imported one and becomes private. Only a local provider may summarise a private entry.

Vectors are stored as JSON, so this works on SQLite and on plain PostgreSQL, where they are compared
in the API process (up to 20,000 entries). If the pgvector extension is installed in the database
(`CREATE EXTENSION vector`), PostgreSQL ranks them instead. The Compose image does not include
pgvector. Word search works without any of this.

Not built: trend analysis, disclosure alerts and the test-proposal review queue.

## AI providers

Choose a provider by the API it speaks. Any third-party service or self-hosted gateway fits one of the
two `*_compatible` kinds with its own base URL; the other kinds are presets.

| Kind | API | Default base URL | Verified against |
| --- | --- | --- | --- |
| `anthropic` | official `anthropic` SDK (`uv sync --extra ai`) | `https://api.anthropic.com` | the real SDK (2.8.0) driving a mocked HTTP transport: request shape, structured output, error mapping |
| `anthropic_compatible` | same SDK, `POST /v1/messages` | none (set `base_url`) | same |
| `openai_compatible` | `POST /chat/completions` | none (set `base_url`) | mocked HTTP only |
| `openrouter` | same | `https://openrouter.ai/api/v1` | mocked HTTP only |
| `gemini` | same (Google's OpenAI-compatible endpoint) | `https://generativelanguage.googleapis.com/v1beta/openai` | mocked HTTP only |
| `mistral` | same | `https://api.mistral.ai/v1` | mocked HTTP only |
| `deepseek` | same | `https://api.deepseek.com` | mocked HTTP only |
| `lmstudio` | same | `http://127.0.0.1:1234/v1` | mocked HTTP only |
| `vllm` | same | none (set `base_url`) | mocked HTTP only |
| `ollama` | `POST /api/chat` | `http://127.0.0.1:11434` | mocked HTTP only |

`ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS` in the environment are ignored; set the address and
extra headers on the provider (extra headers need the `anthropic_compatible` kind).

**No hosted provider has been verified against its live service**, only against mocked HTTP and a local
stub (no API keys on the build machine). Check yours before relying on it:

- **Check** (`apisec ai health <key>`) reads the provider's model list, or for `anthropic` the configured
  model's entry. It proves the address and, where
  the list needs one, the key. A gateway without a model list is reported as reachable, with a note that
  neither the key nor the model was checked.
- **Test request** (dashboard, or `POST /api/v1/ai/providers/{key}/test`) sends one short fixed prompt
  with no project data and validates the answer. It proves key, model and JSON mode together, and a
  hosted provider may charge for it.

```bash
export ANTHROPIC_API_KEY=...                       # the key stays in the environment
uv run apisec ai provider-set claude --kind anthropic --key-env ANTHROPIC_API_KEY \
    --price-in <usd-per-million-input-tokens> --price-out <usd-per-million-output-tokens>
uv run apisec ai provider-set gateway --kind openai_compatible --base-url https://llm.example.com/v1 \
    --model vendor/model --key-env AI_GATEWAY_API_KEY --header-env X-Tenant=AI_GATEWAY_HEADER_1
uv run apisec ai provider-set local --kind ollama --model llama3 --priority 200   # fallback
uv run apisec ai health claude
uv run apisec ai analyze-endpoints shop
uv run apisec ai reviews --project shop
uv run apisec ai decide <suggestion-id> --project shop --accept
uv run apisec ai usage
```

The dashboard's AI models page does the same and can list a provider's models before it is saved.

### Provider options

Set in the dashboard form, or as REST `config`. The CLI covers
the key variable, auth header, extra headers, structured output and prices.

| Option | Meaning |
| --- | --- |
| `auth_header` | Header that carries the key: `authorization` (as `Bearer`), `x-api-key` or `api-key`. `*_compatible` and OpenAI-style kinds |
| `headers_env` | For the same kinds: up to 10 extra gateway headers, as header name → **name** of the environment variable with the value |
| `structured_output` | How to ask for JSON: `json_schema`, `json_object`, or `prompt` (instructions only). Not for `anthropic` or `ollama`. Use a weaker mode if a gateway rejects requests; the answer is validated in every case |
| `max_tokens_field` | `max_tokens` or `max_completion_tokens`, for OpenAI-style servers that accept only one |
| `context_window`, `max_output_tokens` | Limits of the model. For Ollama the window is also requested from the server |
| `price_in_per_mtok`, `price_out_per_mtok` | US dollars per million tokens; both or neither |
| `embedding_model` | Turns on search by meaning (not for the Anthropic kinds, OpenRouter or DeepSeek) |
| `thinking` | `adaptive` (default for `anthropic`) or `off` (default for `anthropic_compatible`), for a model that does not support it |
| `allow_http`, `timeout` | Permit plain HTTP to a remote host; seconds per request |

The `anthropic` kind uses `claude-opus-5-5` unless you name a model.

**Order and fallback.** Providers are tried in ascending `priority`, optionally limited to some tasks. A
provider that errors (after one retry for timeouts, failed connections, 408, 429 and 5xx) or returns unusable output is
passed over and the next one is tried. A provider whose context window is known to be too small, or
that reports no support for structured output, is skipped without sending anything.

**Capabilities** are shown with where they come from: set by you, reported by the provider during a
check, or documented for that API as a whole. Anything else stays "unknown" and is never assumed.

**Cost** is measured when the provider reports it (OpenRouter), otherwise estimated from the prices you
set. No price table is built in; without either, or when another model than the configured one answered,
cost is recorded as unknown, not as zero.

### Tasks

| Task | Status | Sends | Stores |
| --- | --- | --- | --- |
| `endpoint_analysis` | available | up to 200 endpoints: method, host, path template, API type, classification, validation state, parameter **names** | a suggestion grouping endpoints into resources |
| `research_extraction` | available (administrator) | one research entry's title, summary, identifiers, technologies, affected versions, remediation and reference URLs | a suggestion with root cause, preconditions, impact, remediation and citations |
| `finding_triage`, `remediation_explanation`, `test_plan_suggestions` | **unavailable** | | security testing is not implemented, so there is nothing to triage |
| `analyst_chat` | available (analyst) | see below | the conversation |
| `report_drafting` | **not implemented** | | |

### Analyst

The Analyst page answers questions about one project. Each question is sent with a selection of that
project's records: inventory counts, the last 8 scans with their coverage and limitations, the OWASP
map, up to 8 matching research entries, and as many endpoints as fit, those matching the question first
(method, host, path, API type, authentication class, validation, sources, parameter **names**, dates).
Up to six earlier messages of the conversation go along. Private imported entries are left out unless
**every** provider that may answer is local, and so are earlier messages that were based on them.

An answer keeps **facts** apart from **hypotheses** and lists what the records do not cover. Every fact
must cite a record that was sent, or the whole answer is rejected and the next provider is tried. The
page links each cited record and names the model that answered. The check proves that a cited record
exists in this project or in the installation-wide research library, **not that the sentence is a fair
reading of it**. The short answer above the facts carries no citations.

Conversations belong to the person who asked: other members and administrators cannot open them. A
failed question is kept too, with the reason. The analyst is read-only; it cannot scan, change scope or
contact a target.

### Controls

- **Opt-out.** `PUT /api/v1/projects/{id}/ai/opt-out` (project admin). An opted-out project's data
  is never sent; the request is refused before any provider is contacted. Earlier conversations stay
  readable. Research tasks and search by meaning are not tied to a project and carry no project records.
- **Minimal context.** Tasks build their own context from metadata. Parameter values, headers,
  bodies, credentials and evidence are never included.
- **Redaction.** The context then passes through the same redactor as evidence (credentials, tokens,
  keys, e-mail addresses, card numbers). It recognises patterns, so a secret in an unusual format can
  get through. Redaction counts are recorded per call.
- **Untrusted data.** Context is delivered inside an `<untrusted_data>` envelope that the data
  cannot close, under a system policy that says to treat it as data. This lowers the chance that
  text in an advisory or an endpoint path steers the model; it does not make injection impossible,
  which is why the next three controls exist.
- **No tools.** Providers are given no tools and APIsec never acts on model text. A model cannot
  change scope, start a scan, send a request or run a command.
- **Validated output.** Output must be JSON, match the task's schema, and reference only what it
  was given (endpoint refs that were sent; citation URLs that were supplied). Anything else is
  rejected and recorded as `invalid_output`. Accepted output is redacted again before storage.
- **Suggestions only.** Task output is stored as a suggestion labelled as model-generated. A person
  accepts or rejects it. Accepting a research extraction fills empty descriptive fields on that
  entry; it never creates a finding or a test.
- **Accounting.** Every attempt records provider, model, task, actor, tokens, cost, duration and
  redaction counts as soon as it ends, so it stays on record when a later step fails. A provider that was
  skipped was not called and is not in this log. Each task also writes one audit event. Administrators see all of it (AI models
  page, `GET /api/v1/ai/usage`), project admins their own project's part. This log
  holds no prompts or answers, except that the error of a rejected answer can quote a short piece of it.
- **Credentials.** A provider stores the *names* of environment variables, in upper case so that a pasted
  key is normally refused. Values are never stored or returned. `APISEC_*` names are refused, so the
  installation's own secrets cannot be sent to a provider. In turn, a project's test identity may not
  refer to a variable that a provider or research source uses; this is checked when the identity is saved
  and again when a scan starts.
- **Destinations.** Provider URLs must be https, or http to a local or private address; plain HTTP to
  any other host needs `allow_http`. APIsec resolves the host name, checks every address and connects only
  to one it just checked. Metadata and link-local addresses are refused, also inside IPv4-mapped, 6to4,
  Teredo and NAT64 (`64:ff9b::/96`) addresses. Private addresses are allowed, because self-hosted gateways
  live there; only installation administrators can configure a provider. Redirects are not followed.
  Behind the outbound proxy the proxy decides, and a refusal names `APISEC_OUTBOUND_ALLOW_HOSTS`.

### Deployment note

In the Compose stack the API container has no route to the outside. Research and remote AI calls leave
through the `outbound` proxy, which tunnels only to the hosts in `APISEC_OUTBOUND_ALLOW_HOSTS`, on port
443. Add the host of each provider you configure, and put its key in `.env` (see
[deployment.md](deployment.md#research-and-ai-from-the-compose-stack)). A model server given by a
single-word name or a private address bypasses the proxy, so it must be attached to the `backend`
network. No AI call was exercised
in the Compose smoke test.

Not built: response streaming, a circuit breaker that rests a failing provider, and per-project spend
limits.
