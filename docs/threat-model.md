# Threat model

Scope of this document: the APIsec platform itself. It is a tool that sends traffic on an
operator's behalf and ingests hostile content, so it is both a potential weapon and a target.

## Assets

- The operator's **authorisation boundary** (what may be contacted).
- **Credentials**: synthetic test identities, the secret key, database/queue/storage credentials.
- **Collected data**: endpoint inventory, raw discovery events, reports, audit log.
- The **host and network** APIsec runs on (internal services, cloud metadata).

## Actors

| Actor | Capability |
| --- | --- |
| Hostile target | Controls every byte of responses, redirects, DNS answers, JavaScript and timing |
| Hostile document | An uploaded specification, collection or capture crafted to exploit a parser |
| Compromised or buggy external tool | Runs as a child process and tries to read files or reach other hosts |
| Low-privilege user | Holds a valid account and tries to act outside their projects or role |
| Unauthenticated network peer | Can reach the API port |

## Threats and controls

| # | Threat | Control | Verified by |
| --- | --- | --- | --- |
| T1 | Scan reaches hosts outside the authorised scope | Deny-by-default policy; exclusions override inclusions; one policy for all egress paths | `tests/unit/test_scope.py`, shared vectors in Go and Python |
| T2 | SSRF into loopback, private ranges, cloud metadata | Special-purpose ranges blocked by default; metadata addresses (AWS, GCP, Azure IMDS and Azure WireServer `168.63.129.16`, Alibaba, AWS IPv6) blocked even when a range is permitted or explicitly included; ambiguous numeric hosts rejected | `tests/security/test_broker_scope.py`, `test_azure_wireserver_blocked_even_when_explicitly_included`, Go `TestAzureWireServerAlwaysBlocked` |
| T3 | DNS rebinding | Address validated inside the socket connect on the address dialled; a mixed public/private answer is refused whole | `test_dns_rebinding_second_answer_is_validated_again`, Go `TestDialControl…` |
| T4 | Redirect out of scope / credential leak on redirect | Redirects followed manually with a scope check per hop; credentials dropped on origin change | `test_redirect_scope_escape…` |
| T5 | External tool bypasses the proxy | Empty network namespace; only route is a relay to the scope proxy; proxy validates each request on its own connection | `test_isolated_tool_can_only_reach_targets_through_the_scope_proxy`, `test_proxy_checks_every_request_on_a_reused_connection` |
| T6 | Path-level exclusion invisible inside TLS | Proxy refuses `CONNECT` to a host with a path exclusion | same |
| T7 | Tool reads host secrets | Sandbox hides `/home`, `/root`, `/run`, `/tmp`; scrubbed environment; only the tool's own runtime is mounted read-only | `test_sandbox_hides_home_and_control_sockets`, `test_environment_is_scrubbed…` |
| T8 | Command injection through target-derived text | argv arrays only; no shell; option-like and control-character arguments refused; `systemd-run` expansion disabled | `test_no_shell_and_argument_injection` |
| T9 | Resource exhaustion by a target or tool | Request budget, rate limits, response/decompression caps, timeouts, output caps, CPU/file/fd rlimits, cgroup memory and task limits, immediate kill on cancel | `test_response_size_cap…`, `test_cgroup_memory_limit_is_applied`, `test_abandoned_tool_is_killed_immediately` |
| T10 | Malicious import (YAML tags, alias bombs, XXE, remote `$ref`, Postman scripts, deep nesting) | `SafeLoader`, alias budget, size/depth/node bounds, DTDs rejected, remote references never fetched, scripts never run | `tests/unit/test_importers.py` |
| T11 | State-changing or destructive requests | Safe methods by default; `POST/PUT/PATCH` need opt-in that the API cannot grant; `DELETE` always refused; validation never probes state-changing operations | `test_method_policy` |
| T12 | Secrets persisted or leaked in reports/logs | Credentials stored as references or ciphertext; headers, tokens and sensitive parameters redacted before persistence; logs pass through the redactor; reports redacted again on the way out | `test_reports_all_formats`, `tests/unit/test_redaction_findings.py` |
| T13 | Stored XSS / CSV injection through target content in reports | HTML autoescaping with a restrictive CSP; CSV formula neutralisation; downloads served as attachments with `nosniff`, a sandbox CSP and an RFC 6266 `Content-Disposition` that strips control characters and path separators | `test_report_content_from_targets_is_neutralised`, `tests/unit/test_disposition.py` |
| T14 | Cross-project access (IDOR) | Project is taken from the URL, role from the database; object ids are checked against the project; non-members get 404 | `test_project_level_rbac_and_cross_project_isolation` |
| T15 | Privilege escalation between roles | Role ladder enforced server-side; no self-promotion; owners cannot be demoted by admins; last owner retained | same |
| T16 | Credential guessing | scrypt password hashing; uniform failure response; per-account throttle; hashed, expiring, revocable tokens | `test_authentication`, `test_login_throttling` |
| T17 | Remote client raises scan limits | Server-side ceilings; `allow_state_changing` not settable through the API | `test_validation_limits_and_error_shape` |
| T18 | Excluded tools reintroduced | Guard in adapter base, registry, runner, config validator, installer and Go supervisor; repository scan test | `tests/security/test_exclusions_and_isolation.py`, Go `TestForbiddenToolsRefused` |
| T19 | Reconnaissance presented as a security assessment | Fixed statement in every scan, report, API response and dashboard screen; `findings` always empty; SARIF `results` empty | `tests/contract/test_testing_contracts.py`, report tests |
| T20 | A credential reference (`env:NAME`) used to send the installation's own secrets to a chosen host | References to `APISEC_*` variables are refused when saved (test identities, AI providers, research sources) and again when resolved. A test identity may not refer to a variable that the installation uses for its AI providers or research sources: refused when saved and again when a scan starts | `test_env_references_cannot_name_apisec_secrets` (the `APISEC_*` rule) |
| T21 | A model provider address used to reach internal services or cloud metadata | Only installation administrators configure providers; the connection goes only to an address that was just checked; metadata and link-local addresses refused, also inside IPv4-mapped, 6to4, Teredo and NAT64 (`64:ff9b::/96`) addresses; no redirects; in Compose, public hosts only through the allow-list | `test_base_url_rules`, `test_provider_name_resolving_to_metadata_is_refused`, `tests/security/test_outbound_proxy.py` |
| T22 | One user reads another's analyst conversation, or another project's | Conversations are looked up by project and creator; anything else is 404 | `test_isolation_roles_and_opt_out` |
| T23 | Text in an endpoint, advisory or imported report instructs a model (prompt injection) | The model has no tools and nothing it returns is acted on; data arrives in an envelope it cannot close; output must match a schema and cite only records that were sent; it is shown as text and stored as a suggestion or an answer. Wording is not protected, see below | `test_research_extraction_redacts_isolates_validates_and_falls_back`, `test_facts_need_a_citation` |

## Residual risks and assumptions

- **The worker has outbound network access.** In-process requests are policy-checked, but the
  container itself can reach the network. Restrict the `egress` Docker network at the host
  firewall to the ranges you are authorised to test.
- **Preflight-only tools** (Kiterunner, grpcurl, nmap, masscan, naabu) cannot be forced through
  the proxy. They are off unless `adapters.allow_preflight_only` is set, receive only validated
  inputs, and port scanners additionally need a separate project-level authorisation.
- **Network isolation needs bubblewrap and user namespaces.** Inside the provided containers
  neither is available, so external tools there are pointed at the proxy but not confined to it;
  the scan records this as a limitation. The provided image ships no external tools.
- **Memory limits for tools** rely on a systemd user scope (hosts) or container limits (Compose).
  Where neither exists there is no memory ceiling.
- **AI providers receive project metadata** (host names, endpoint paths, parameter names and scan
  summaries, redacted) when an analyst asks a question or runs an AI task. Projects can opt out. See
  [research-and-ai.md](research-and-ai.md).
- **Prompt injection can still mislead what a model writes.** Text from a target or a report can bend the
  wording of an answer or a suggestion. The checks limit what that can cause, not what it can say.
- **A citation proves that a record exists, not that the wording is right.** An analyst answer can cite
  a real endpoint and still misread it.
- **Redaction is pattern based.** It removes the formats it knows from model context, embeddings and
  imported titles and summaries. A secret in another format, or a name in free text, gets through.
- **Imported reports are private only up to a point.** Every signed-in user can read them. They are held
  back from remote providers in search by meaning, analyst answers and extractions. A provider counts as
  local by its address, so a local gateway that forwards to a hosted model receives them too.
- **An administrator can point a provider at internal services.** Private addresses are allowed for
  self-hosted gateways. Hosts given by a single-word name or a private address bypass the outbound proxy
  and its allow-list; in Compose that includes the other services on the `backend` network.
- **No hosted AI provider has been verified against its live service**, only against mocked HTTP and a
  local stub.
- **Other environment variables can be named.** A project admin may reference any variable that is neither
  `APISEC_*` nor in use by an AI provider or research source, and its value is then sent to that project's
  targets. Keep unrelated secrets out of the environment APIsec runs in.
- **The login throttle is per process.** Multiple API replicas each count separately.
- **TLS** is not terminated by APIsec. Remote access requires a reverse proxy.
- **Passive adapters disclose target names** to third parties (certificate logs, archives).
- **The secret key** protects stored credentials; whoever holds it and the database can read them.
- The operator is trusted. Someone with shell access to the host can change scope and limits.
