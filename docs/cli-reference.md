# CLI reference

Generated from the command definitions by `scripts/generate_docs.py`.

Global option: `--json` (before the subcommand) for machine-readable output.

Exit codes: `0` ok, `2` validation, `3` not found, `4` scope/authorisation/policy refusal, `5` scan failed, `6` scan cancelled.

### `apisec admin create-user` `EMAIL`

Create a dashboard/API account. The password is read from an environment variable, never argv.

- `--superuser` administrator over all projects
- `--password-env` environment variable holding the password (default `APISEC_NEW_USER_PASSWORD`)

### `apisec admin gen-key`

Print a new value for APISEC_SECRET_KEY (encrypts stored credentials and evidence).

### `apisec admin migrate`

Apply database migrations (PostgreSQL). SQLite databases are created automatically.

- `--revision`  (default `head`)

### `apisec admin reset-password` `EMAIL`

Set a user's password and revoke all their sessions and API tokens. Read from an environment variable, never argv.

- `--password-env` environment variable holding the new password (default `APISEC_NEW_USER_PASSWORD`)

### `apisec admin status`

Show which back-ends this installation is using and whether they respond.

### `apisec ai analyze-endpoints` `PROJECT`

Ask a model to group the endpoint inventory. Sends metadata only; the result is a suggestion.

### `apisec ai decide` `REVIEW_ID`

- `--accept`
- `--project` project slug or id for project suggestions (default ``)

### `apisec ai extract-research` `KNOWLEDGE_ID`

Ask a model to summarise one ingested advisory. The result is a suggestion.

### `apisec ai health` `KEY`

Check that a provider is reachable and the credential works.

### `apisec ai provider-remove` `KEY`

### `apisec ai provider-set` `KEY`

Create or replace a provider. API keys are referenced by environment variable name, never stored.

- `--kind` openai_compatible or anthropic_compatible for any service with a base URL; or anthropic | openrouter | gemini | mistral | deepseek | ollama | lmstudio | vllm
- `--model`  (default ``)
- `--base-url` API root, e.g. https://gateway.example.com/v1 (required for the *_compatible kinds and vllm) (default ``)
- `--key-env` NAME of the environment variable holding the API key (default ``)
- `--priority`  (default `100`)
- `--disabled`
- `--task` restrict to these tasks (default: all)
- `--auth-header` header that carries the key: authorization | x-api-key | api-key (default ``)
- `--header-env` extra gateway header as Header-Name=ENV_VARIABLE (repeatable)
- `--structured-output` how to ask for JSON: json_schema | json_object | prompt (default ``)
- `--price-in` USD per million input tokens for this model (from your provider's price list)
- `--price-out` USD per million output tokens. Without both prices, cost is recorded as unknown

### `apisec ai providers`

### `apisec ai reviews`

- `--project` project slug or id; omit for research suggestions (default ``)

### `apisec ai tasks`

### `apisec ai usage`

- `--limit`  (default `20`)

### `apisec auth add` `PROJECT` `NAME`

Register a synthetic identity (user_a, user_b, admin_test). Only the variable name is stored.

- `--secret-env` environment variable holding the credential
- `--role`  (default `user`)
- `--kind`  (default `bearer`)
- `--header-name`  (default `Authorization`)
- `--privileged`

### `apisec config apply` `PATH`

Create or update a project, its scope, targets and identities from a config file.

### `apisec config validate` `PATH`

### `apisec endpoint list` `PROJECT`

- `--classification`
- `--validation`
- `--source`
- `--method`
- `--search`
- `--limit`  (default `200`)

### `apisec project authorize` `PROJECT`

Record that you hold authorisation to test this project's scope. Required before any scan.

- `--statement` who authorised testing, for what, until when
- `--by` your name or e-mail (default `cli`)

### `apisec project create` `NAME`

- `--slug` short id, e.g. shop-api

### `apisec project list`

### `apisec report export` `SCAN_ID`

Render a report for a scan. Every report states that security testing was not run.

- `--format` json|csv|html|sarif|pdf (default `html`)
- `--output, -o` file to write (default: ./apisec-<scan>.<ext>)

### `apisec research search` `QUERY`

- `--cwe`  (default ``)
- `--owasp`  (default ``)
- `--severity`  (default ``)
- `--limit`  (default `20`)

### `apisec research sources`

### `apisec research sync` `SOURCE`

Fetch research from one source. Nothing fetched is executed.

- `--limit`  (default `50`)
- `--acknowledge` I am authorised to ingest this source
- `--path` local-export: JSON export file (default ``)

### `apisec scan cancel` `SCAN_ID`

### `apisec scan plan` `PROJECT`

Resolve and record the full scan configuration without sending anything.

- `--profile`  (default `standard`)
- `--import`
- `--budget` limit override key=value
- `--enable` adapter to enable
- `--disable`
- `--stage` custom profile: stage to run

### `apisec scan run` `SCAN_ID`

- `--queue` enqueue for a worker instead of running here

### `apisec scan status` `SCAN_ID`

### `apisec scope add` `PROJECT` `PATTERN`

- `--kind` domain|wildcard|cidr|url_prefix (default `domain`)
- `--exclude` exclusion (overrides inclusions)
- `--port` allowed port (repeatable); default 80 and 443
- `--any-port`

### `apisec scope allow-private` `PROJECT` `CIDR`

Explicitly permit a private/loopback lab range (blocked by default).

### `apisec scope preview` `PROJECT`

Show exactly what a scan would be allowed to contact. Sends nothing.

- `--url` extra URL to evaluate (repeatable)

### `apisec serve`

Run the REST API and dashboard (APISEC_API_HOST / APISEC_API_PORT).

### `apisec target add` `PROJECT` `BASE_URL`

- `--name` label (default ``)

### `apisec tools list`

### `apisec tools verify`

Detect installed tools and versions. Missing optional tools never break a scan.

- `--strict` exit non-zero if any adapter is unavailable
