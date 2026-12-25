# REST API reference

Generated from the application's OpenAPI document (`docs/api/openapi.json`) by `scripts/generate_docs.py`.
Interactive documentation is served at `/api/v1/docs`.

**Security testing: NOT IMPLEMENTED / NOT RUN.** The `findings` resource is reserved and always empty.

All routes except `GET /api/v1/health` and `POST /api/v1/auth/login` need `Authorization: Bearer <token>`.
Errors: `{"error": {"code", "message", "details"}}`. Lists are paginated with `limit` and `offset`.

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/api/v1/ai/executions` | Executions |
| GET | `/api/v1/ai/provider-kinds` | Provider Kinds |
| POST | `/api/v1/ai/provider-models` | List models for connection details that are not saved yet. Nothing is stored but the audit event. |
| PUT | `/api/v1/ai/provider-order` | Provider Order |
| GET | `/api/v1/ai/providers` | Providers |
| DELETE | `/api/v1/ai/providers/{key}` | Delete Provider |
| PUT | `/api/v1/ai/providers/{key}` | Set Provider |
| GET | `/api/v1/ai/providers/{key}/checks` | Provider Checks |
| POST | `/api/v1/ai/providers/{key}/health` | Provider Health |
| GET | `/api/v1/ai/providers/{key}/models` | The provider's own model list, fetched now with the configured credential. |
| POST | `/api/v1/ai/providers/{key}/test` | Send one small fixed prompt and check the reply. May cost a few tokens. |
| GET | `/api/v1/ai/reviews` | Research Reviews |
| POST | `/api/v1/ai/reviews/{review_id}/decision` | Research Decision |
| GET | `/api/v1/ai/routes` | Per task, the enabled providers in the order they would be tried. |
| GET | `/api/v1/ai/tasks` | Tasks |
| GET | `/api/v1/ai/usage` | Usage |
| POST | `/api/v1/auth/login` | Login |
| POST | `/api/v1/auth/logout` | Logout |
| GET | `/api/v1/auth/me` | Me |
| POST | `/api/v1/auth/password` | Change your own password. All your other sessions and API tokens are revoked; this one stays valid. |
| POST | `/api/v1/auth/tokens` | Create a long-lived API token (for CI). The value is shown once. |
| GET | `/api/v1/health` | Liveness and dependency health. Unauthenticated; reveals no configuration. |
| GET | `/api/v1/meta` | What this installation can and cannot do. The dashboard renders its notices from this. |
| GET | `/api/v1/projects` | List Projects |
| POST | `/api/v1/projects` | Create Project |
| DELETE | `/api/v1/projects/{project_id}` | Delete Project |
| GET | `/api/v1/projects/{project_id}` | Get Project |
| POST | `/api/v1/projects/{project_id}/ai/analyst` | Answer a question from this project's stored records. Read-only: the model has no tools. |
| GET | `/api/v1/projects/{project_id}/ai/conversations` | The caller's own conversations in this project. |
| DELETE | `/api/v1/projects/{project_id}/ai/conversations/{conversation_id}` | Delete Conversation |
| GET | `/api/v1/projects/{project_id}/ai/conversations/{conversation_id}` | Conversation |
| POST | `/api/v1/projects/{project_id}/ai/endpoint-analysis` | Send endpoint inventory metadata (no values, headers or bodies) to the configured model. |
| PUT | `/api/v1/projects/{project_id}/ai/opt-out` | Opt Out |
| GET | `/api/v1/projects/{project_id}/ai/reviews` | Project Reviews |
| POST | `/api/v1/projects/{project_id}/ai/reviews/{review_id}/decision` | Project Decision |
| GET | `/api/v1/projects/{project_id}/ai/status` | Whether AI tasks can run for this project, without revealing how providers are configured. |
| GET | `/api/v1/projects/{project_id}/ai/usage` | Project Usage |
| GET | `/api/v1/projects/{project_id}/assets` | List Assets |
| GET | `/api/v1/projects/{project_id}/audit` | Audit Log |
| GET | `/api/v1/projects/{project_id}/auth-contexts` | List Auth Contexts |
| POST | `/api/v1/projects/{project_id}/auth-contexts` | Add Auth Context |
| POST | `/api/v1/projects/{project_id}/authorization` | Authorize |
| GET | `/api/v1/projects/{project_id}/endpoints` | List Endpoints |
| GET | `/api/v1/projects/{project_id}/endpoints/facets` | Counts for the inventory filters. |
| GET | `/api/v1/projects/{project_id}/endpoints/{endpoint_id}` | One endpoint with its full provenance: every observation and the raw event behind it. |
| GET | `/api/v1/projects/{project_id}/findings` | Reserved. Findings come from security tests, and none are implemented. |
| GET | `/api/v1/projects/{project_id}/imports` | List Imports |
| POST | `/api/v1/projects/{project_id}/imports` | Upload a specification or proxy capture. It is parsed (never executed) and kept for scans. |
| GET | `/api/v1/projects/{project_id}/insights/auth` | Auth Insight |
| GET | `/api/v1/projects/{project_id}/insights/compare` | What one scan observed that another did not. Both must belong to this project. |
| GET | `/api/v1/projects/{project_id}/insights/drift` | Compare the inventory with an imported OpenAPI document. |
| GET | `/api/v1/projects/{project_id}/insights/owasp` | OWASP API Top 10 reference map. Not a test result. |
| GET | `/api/v1/projects/{project_id}/insights/structure` | Endpoints grouped by host and resource, with identifiers several resources share. |
| GET | `/api/v1/projects/{project_id}/insights/timeline` | Timeline |
| GET | `/api/v1/projects/{project_id}/members` | List Members |
| PUT | `/api/v1/projects/{project_id}/members` | Set Member |
| DELETE | `/api/v1/projects/{project_id}/members/{user_id}` | Remove Member |
| GET | `/api/v1/projects/{project_id}/reports/{artifact_id}/download` | Download a generated report. The object key comes from the database row for this project, |
| GET | `/api/v1/projects/{project_id}/scans` | List Scans |
| POST | `/api/v1/projects/{project_id}/scans` | Plan a scan (and optionally start it). Limits can only be set within the server's bounds |
| GET | `/api/v1/projects/{project_id}/scans/{scan_id}` | Scan Status |
| POST | `/api/v1/projects/{project_id}/scans/{scan_id}/cancel` | Cancel Scan |
| GET | `/api/v1/projects/{project_id}/scans/{scan_id}/coverage` | Scan Coverage |
| GET | `/api/v1/projects/{project_id}/scans/{scan_id}/reports` | List Reports |
| POST | `/api/v1/projects/{project_id}/scans/{scan_id}/reports` | Create Report |
| POST | `/api/v1/projects/{project_id}/scans/{scan_id}/resume` | Resume Scan |
| POST | `/api/v1/projects/{project_id}/scans/{scan_id}/start` | Start Scan |
| GET | `/api/v1/projects/{project_id}/scope` | Get Scope |
| POST | `/api/v1/projects/{project_id}/scope/preview` | Evaluate the scope against the targets and any extra URLs. Sends nothing. |
| POST | `/api/v1/projects/{project_id}/scope/private-ranges` | Permit a private/loopback lab range. Owner only: this widens what scans may reach. |
| POST | `/api/v1/projects/{project_id}/scope/rules` | Add Rule |
| DELETE | `/api/v1/projects/{project_id}/scope/rules/{rule_id}` | Delete Rule |
| GET | `/api/v1/projects/{project_id}/targets` | List Targets |
| POST | `/api/v1/projects/{project_id}/targets` | Add Target |
| DELETE | `/api/v1/projects/{project_id}/targets/{target_id}` | Delete Target |
| POST | `/api/v1/research/import` | Ingest a JSON report export. Parsed as data and never run. Report bodies and code are not kept. |
| GET | `/api/v1/research/knowledge` | Search |
| GET | `/api/v1/research/knowledge/{knowledge_id}` | Knowledge |
| POST | `/api/v1/research/knowledge/{knowledge_id}/ai-extraction` | Ask a model to summarise one advisory. The result is a suggestion until accepted. |
| GET | `/api/v1/research/overview` | Overview |
| POST | `/api/v1/research/semantic/index` | Compute missing embeddings with the configured provider. Sends advisory text to it. |
| GET | `/api/v1/research/semantic/search` | Closest entries by meaning. The query is sent to the configured embedding provider. |
| GET | `/api/v1/research/sources` | Sources |
| PUT | `/api/v1/research/sources/{key}` | Configure |
| POST | `/api/v1/research/sources/{key}/sync` | Fetch from one source now. Administrator only; respects the source's rate limits. |
| GET | `/api/v1/research/syncs` | Syncs |
| GET | `/api/v1/tools` | Adapter catalogue. `verify=true` also detects what is installed on the worker host. |
| GET | `/api/v1/users` | List Users |
| POST | `/api/v1/users` | Create User |
| POST | `/api/v1/users/{user_id}/deactivate` | Deactivate User |
| POST | `/api/v1/users/{user_id}/password` | Administrator reset. Every session and API token of that user is revoked. |
