// Typed client for the APIsec REST API. Every screen gets its data from here; there is no mock data.

export type SecurityTesting = { implemented: boolean; status: string; run: boolean; statement: string; detail: string };
export type Meta = {
  version: string;
  mode: string;
  security_testing: SecurityTesting;
  profiles: { name: string; description: string; adapters: string[]; contacts_target: boolean; limits: Record<string, unknown> }[];
  report_formats: string[];
  import_kinds: string[];
  excluded_tools: string[];
  deferred_adapters: string[];
  user: { email: string; is_superuser: boolean };
};
export type Project = {
  id: string; name: string; slug: string; description: string; role: string | null;
  authorization_acknowledged: boolean; authorization_statement: string; authorization_acknowledged_by: string;
  authorization_acknowledged_at: string | null; allow_private_cidrs: string[]; ai_opt_out: boolean;
  counts: { targets: number; scope_rules: number; assets: number; endpoints: number; scans: number; findings: number };
};
export type Target = { id: string; name: string; base_url: string };
export type ScopeRule = { id: string; action: "include" | "exclude"; kind: string; pattern: string; ports: number[]; any_port: boolean; note?: string };
export type Scope = { rules: ScopeRule[]; allow_private_cidrs: string[] };
export type Preview = {
  ready: boolean; authorization_acknowledged: boolean; always_blocked: string; default_ports: number[];
  targets: { url: string; allowed: boolean; reason: string; detail: string }[];
};
export type AdapterRun = { adapter: string; stage: string; status: string; version: string; events: number; duration_ms: number; error: string };
export type Coverage = {
  assets_discovered: number; endpoints_total: number; endpoints_validated: number;
  endpoints_by_method: Record<string, number>; endpoints_by_classification: Record<string, number>;
  endpoints_by_validation_state: Record<string, number>; source_contribution: Record<string, number>;
  unique_endpoints_per_source: Record<string, number>; adapters_unavailable: string[];
  adapter_failures: Record<string, string>; request_budget: { used: number; limit: number }; limitations: string[];
};
export type Scan = {
  id: string; profile: string; status: string; stage: string; stages: Record<string, string>; config_hash: string;
  started_at: string | null; finished_at: string | null; created_at: string; requested_by: string; error: string;
  limitations: string[]; coverage: Partial<Coverage>; stats: Record<string, unknown>; adapters: AdapterRun[];
  security_testing: SecurityTesting; cancel_requested: boolean; tool_versions: Record<string, { available: boolean; version: string }>;
};
export type ScanSummary = {
  id: string; profile: string; status: string; stage: string; requested_by: string; created_at: string;
  started_at: string | null; finished_at: string | null; endpoints_total: number | null; endpoints_validated: number | null;
  requests_used: number | null; error: string;
};
export type Parameter = { name: string; in: string; required: boolean; type: string | null; value_classes: string[]; sources: string[] };
export type Observation = {
  source: string; classification: string; original_url: string; query: string; status_code: number | null;
  observed_at: string; source_timestamp: string | null; scan_id?: string | null;
  event?: { kind: string; url: string | null; method: string | null; raw: Record<string, unknown>; content_hash: string } | null;
};
export type Endpoint = {
  id: string; method: string; method_assumed: boolean; canonical_url: string; original_url: string; host: string;
  path_template: string; template_evidence: string; api_type: string; classification: string; source_classification: string;
  validation_state: string; confidence: number; confidence_factors: string[]; sources: string[]; auth_requirements: string[];
  response_fingerprints: Record<string, unknown>; deprecated: boolean; first_seen: string; last_seen: string;
  auth_class: AuthClass; request_content_types: string[]; response_content_types: string[]; spec_ref: string | null;
  parameters: Parameter[]; observations?: Observation[];
};
export type EndpointDetail = Endpoint & {
  auth_class_description: string; related: EndpointBrief[]; history: EndpointHistory[];
  request_schemas: { content_type: string; source: string; schema: unknown }[];
  response_schemas: { status: string; content_type: string; source: string; schema: unknown }[];
};

// ---- analysis of the stored inventory -------------------------------------------------------
export type AuthClass = "observed_required" | "declared_but_open" | "declared" | "open" | "unknown";
export type EndpointBrief = { id: string; method: string; host: string; path_template: string; validation_state: string; auth_class: AuthClass };
export type ScanBrief = { id: string; profile: string; status: string; created_at: string; finished_at: string | null };
export type EndpointHistory = { scan: ScanBrief; sources: string[]; observations: number; status: number | null; status_changed: boolean };
export type StatusChange = EndpointBrief & { status_before: number; status_after: number };
export type ResourceGroup = {
  id: string; host: string; name: string; count: number; methods: string[]; auth: Partial<Record<AuthClass, number>>; endpoints: EndpointBrief[];
};
export type Structure = { groups: ResourceGroup[]; shared_identifiers: { identifier: string; groups: string[] }[] };
export type AuthInsight = {
  classes: { key: AuthClass; description: string; count: number }[]; hosts: ({ host: string } & Record<AuthClass, number>)[];
  schemes: Record<string, number>; review: EndpointBrief[];
};
export type OwaspRow = {
  category: string; title: string; basis: string; endpoints: number | null; sample: EndpointBrief[]; research_entries: number; tested: boolean; why_unknown: string;
};
export type OwaspMap = { categories: OwaspRow[]; endpoints_total: number; security_testing: SecurityTesting; note: string };
export type TimelineRow = {
  scan: ScanBrief; observed: number; known_total: number; new_count: number; new: EndpointBrief[]; status_changed: StatusChange[]; status_changed_count: number;
};
export type Comparison = {
  base: ScanBrief; other: ScanBrief; added: EndpointBrief[]; missing: EndpointBrief[]; status_changed: StatusChange[];
  counts: Record<"base" | "other" | "added" | "missing" | "status_changed" | "common", number>; caveats: string[]; note: string;
};
export type Drift = {
  import: { id: string; name: string; created_at: string }; hosts: string[];
  counts: Record<"spec_operations" | "matched" | "undocumented" | "unobserved" | "auth_mismatch" | "extra_parameters", number>;
  undocumented: (EndpointBrief & { sources: string[] })[];
  unobserved: { method: string; host: string; path_template: string; endpoint_id: string | null; spec_ref: string | null }[];
  auth_mismatch: (EndpointBrief & { detail: string })[]; extra_parameters: (EndpointBrief & { parameters: string[] })[];
  warnings: string[]; note: string;
};

// ---- AI -------------------------------------------------------------------------------------
export type ProviderKind = {
  kind: string; title: string; default_base_url: string; requires_key: boolean; key_env_hint: string; requires_model: boolean;
  requires_base_url: boolean; endpoint_path: string; gateway_options: boolean; openai_style: boolean; local: boolean;
  structured_output: string; streaming: boolean; embeddings: boolean;
};
export type Capability<T> = { value: T | null; source: "operator" | "provider" | "api" | "unknown" };
export type ProviderCheck = { at: string; ok: boolean; model: string; model_listed: boolean | null; error: string; duration_ms: number; actor: string };
export type ProviderConfig = Record<string, string | number | boolean | Record<string, string>>;
export type ProviderInput = {
  kind: string; model: string; base_url: string; key_env: string; enabled: boolean; priority: number; tasks: string[]; config: ProviderConfig;
};
export type Provider = ProviderInput & {
  key: string; key_present: boolean; missing_env: string[]; via_outbound_proxy: boolean; effective_model: string;
  capabilities: {
    context_window: Capability<number>; max_output_tokens: Capability<number>; structured_output: Capability<string>;
    streaming: Capability<boolean>; embeddings: Capability<boolean>;
  };
  last_check: ProviderCheck | null; last_call: { at: string; status: string; task: string; error: string } | null;
};
export type ModelInfo = { id: string; context_window: number | null; max_output_tokens: number | null; structured_output: boolean | null };
export type HealthResult = { key: string; ok: boolean; error?: string; note?: string; model?: string; model_listed?: boolean | null; duration_ms: number };
export type TestResult = { key: string; ok: boolean; error: string; model: string; duration_ms: number; input_tokens: number | null; output_tokens: number | null };
export type AiTask = { name: string; description: string; status: string; reason: string };
export type Execution = {
  id: string; at: string; actor: string; project_id: string | null; provider: string; model: string; task: string; status: string; input_tokens: number;
  output_tokens: number; usage_status: "reported" | "unavailable"; cost_status: string; cost_usd: number | null; duration_ms: number; error: string;
  redaction_counts: Record<string, number>; context_refs: number;
};
export type UsageTotal = {
  provider: string; task: string; status: string; calls: number; input_tokens: number; output_tokens: number; calls_without_usage: number;
  calls_with_unknown_cost: number; cost_usd: number | null; cost_known_part_usd: number; cost_measured_usd: number; cost_estimated_usd: number;
};
export type Usage = {
  totals: UsageTotal[]; recent: Execution[];
  daily: { day: string; calls: number; failed: number; input_tokens: number; output_tokens: number }[];
};
export type Review = {
  id: string; task: string; provider: string; model: string; status: string; reviewed_by: string; created_at: string;
  subject: { type: string; id: string; key?: string } | null; result: Record<string, unknown> | null; note: string; endpoints: Record<string, string>;
};
export type TaskAttempt = { provider: string; status: string; error: string };
export type TaskResponse = { task: string; status: string; provider: string; model: string; attempts: TaskAttempt[]; review: Review | null };
export type AiStatus = { ai_opt_out: boolean; ready: boolean; tasks: Record<string, boolean> };
export type RecordRef = { type: "endpoint" | "scan" | "research" | "owasp" | "project"; id: string; label: string };
export type AnalystMessage = {
  id: string; role: "user" | "assistant"; status: string; content: string; created_at: string; provider: string; model: string;
  facts: { statement: string; refs: string[] }[]; hypotheses: { statement: string; refs: string[]; verify: string }[]; gaps: string[];
  records: Record<string, RecordRef>; sent: Record<string, number>; attempts: TaskAttempt[]; redactions: number;
};
export type ConversationBrief = { id: string; title: string; created_at: string; updated_at: string };
export type Conversation = ConversationBrief & { project: { id: string; name: string }; note: string; messages: AnalystMessage[] };

// ---- research -------------------------------------------------------------------------------
export type Knowledge = {
  id: string; key: string; title: string; severity: string; cve_ids: string[]; ghsa_ids: string[]; cwe_ids: string[]; owasp: string[];
  technologies: string[]; state: string; published_at: string | null; api_relevant: boolean; score?: number;
};
export type KnowledgeDetail = Knowledge & {
  summary: string; remediation: string; root_cause: string; preconditions: string; impact: string; affected_versions: { package?: string; range?: string; first_patched?: string }[]; note: string; model_written: Record<string, string>;
  references: { url: string; kind: string; source: string }[];
  attribution: { source: string; source_name: string; external_id: string; url: string; attribution: string; license: string; published_at: string | null; fetched_at: string }[];
};
/** `withheld`: private imported entries that are never sent to a remote embedding provider. They are not part of `entries`. */
export type SemanticStatus = { available: boolean; provider: string; model: string; entries: number; withheld: number; indexed: number; ready: boolean; engine: string; reason: string };
export type ResearchOverview = {
  total: number; severity: Record<string, number>; cwe: Record<string, number>; owasp: { category: string; title: string; count: number }[]; semantic: SemanticStatus;
};
export type ResearchSource = {
  key: string; name: string; kind: string; url: string; license: string; terms_note: string; requires_authorization: boolean;
  authorization_acknowledged: boolean; enabled: boolean; last_sync_at: string | null; config: Record<string, string | number | boolean>;
};
export type SyncRun = {
  source: string; status: string; started_at: string; finished_at: string | null; fetched: number; created: number; updated: number; deduplicated: number; error: string;
};
export type SyncResult = { source: string; status: string; error: string; fetched: number; created: number; updated: number; deduplicated: number; unchanged: number };
export type Page<T> = { total: number; limit: number; offset: number; items: T[] };
export type Adapter = {
  name: string; title: string; kind: string; pinned_version: string | null; available?: boolean; version?: string; reason?: string;
  version_matches_pin?: boolean | null;
  capabilities: { stage: string; network: string; scope_enforcement: string; requires_explicit_enable: boolean; active: boolean };
};
export type Report = { id: string; format: string; name: string; size: number; sha256: string; created_at: string };
export type ImportDoc = { id: string; kind: string; name: string; sha256: string; size: number; created_at: string };
export type Member = { user_id: string; email: string; role: string };
export type User = { id: string; email: string; display_name: string; is_active: boolean; is_superuser: boolean };
export type AuditEvent = { id: string; at: string; actor: string; action: string; resource_type: string; resource_id: string; detail: Record<string, unknown> };

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details: Record<string, unknown> = {}) {
    super(message);
  }
}

const TOKEN_KEY = "apisec.token";
let token: string | null = null;
let onUnauthorized: () => void = () => {};

export function loadToken(): string | null {
  if (token === null) {
    try { token = sessionStorage.getItem(TOKEN_KEY); } catch { token = null; }
  }
  return token;
}
export function setToken(value: string | null): void {
  token = value;
  try { if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY); } catch { /* storage unavailable: keep in memory */ }
}
export function setUnauthorizedHandler(fn: () => void): void { onUnauthorized = fn; }

async function request<T>(method: string, path: string, body?: unknown, raw = false): Promise<T> {
  const headers: Record<string, string> = {};
  const t = loadToken();
  if (t) headers.Authorization = `Bearer ${t}`;
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, { method, headers, body: payload });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the APIsec API. Is the server running?");
  }
  if (res.status === 401 && path !== "/auth/login") { setToken(null); onUnauthorized(); }
  if (!res.ok) {
    let code = "http_error", message = `Request failed (${res.status})`, details = {};
    try { const j = await res.json(); code = j.error?.code ?? code; message = j.error?.message ?? message; details = j.error?.details ?? {}; } catch { /* non-JSON error body */ }
    throw new ApiError(res.status, code, message, details);
  }
  if (raw) return (await res.blob()) as T;
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const q = (params: Record<string, string | number | undefined | null>) => {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  const s = sp.toString();
  return s ? `?${s}` : "";
};
const p = (id: string) => `/projects/${encodeURIComponent(id)}`;
const ai = (key: string) => `/ai/providers/${encodeURIComponent(key)}`;

export const api = {
  login: (email: string, password: string) => request<{ token: string }>("POST", "/auth/login", { email, password }),
  logout: () => request<void>("POST", "/auth/logout"),
  meta: () => request<Meta>("GET", "/meta"),
  projects: () => request<Project[]>("GET", "/projects"),
  createProject: (b: { name: string; slug: string; description: string }) => request<Project>("POST", "/projects", b),
  project: (id: string) => request<Project>("GET", p(id)),
  authorize: (id: string, statement: string) => request<Project>("POST", `${p(id)}/authorization`, { statement }),
  targets: (id: string) => request<Target[]>("GET", `${p(id)}/targets`),
  addTarget: (id: string, base_url: string, name: string) => request<Target>("POST", `${p(id)}/targets`, { base_url, name }),
  deleteTarget: (id: string, tid: string) => request<void>("DELETE", `${p(id)}/targets/${tid}`),
  scope: (id: string) => request<Scope>("GET", `${p(id)}/scope`),
  addRule: (id: string, b: Omit<ScopeRule, "id">) => request<ScopeRule>("POST", `${p(id)}/scope/rules`, b),
  deleteRule: (id: string, rid: string) => request<void>("DELETE", `${p(id)}/scope/rules/${rid}`),
  allowPrivate: (id: string, cidr: string) => request<{ allow_private_cidrs: string[] }>("POST", `${p(id)}/scope/private-ranges`, { cidr }),
  preview: (id: string, urls: string[]) => request<Preview>("POST", `${p(id)}/scope/preview`, { urls }),
  scans: (id: string, limit = 50, offset = 0) => request<Page<ScanSummary>>("GET", `${p(id)}/scans${q({ limit, offset })}`),
  planScan: (id: string, b: Record<string, unknown>) => request<Scan>("POST", `${p(id)}/scans`, b),
  scan: (id: string, sid: string) => request<Scan>("GET", `${p(id)}/scans/${sid}`),
  scanAction: (id: string, sid: string, action: "start" | "cancel" | "resume") => request<Scan>("POST", `${p(id)}/scans/${sid}/${action}`),
  reports: (id: string, sid: string) => request<Report[]>("GET", `${p(id)}/scans/${sid}/reports`),
  createReport: (id: string, sid: string, format: string) => request<Report>("POST", `${p(id)}/scans/${sid}/reports`, { format }),
  downloadReport: (id: string, rid: string) => request<Blob>("GET", `${p(id)}/reports/${rid}/download`, undefined, true),
  endpoints: (id: string, f: Record<string, string | number | undefined>) => request<Page<Endpoint>>("GET", `${p(id)}/endpoints${q(f)}`),
  facets: (id: string) => request<Record<string, Record<string, number>>>("GET", `${p(id)}/endpoints/facets`),
  endpoint: (id: string, eid: string) => request<EndpointDetail>("GET", `${p(id)}/endpoints/${eid}`),
  imports: (id: string) => request<ImportDoc[]>("GET", `${p(id)}/imports`),
  uploadImport: (id: string, kind: string, file: File, baseUrl: string) => {
    const fd = new FormData();
    fd.set("kind", kind); fd.set("file", file);
    if (baseUrl) fd.set("base_url", baseUrl);
    return request<{ artifact_id: string; events: number; warnings: string[] }>("POST", `${p(id)}/imports`, fd);
  },
  members: (id: string) => request<Member[]>("GET", `${p(id)}/members`),
  setMember: (id: string, email: string, role: string) => request<Member>("PUT", `${p(id)}/members`, { email, role }),
  removeMember: (id: string, uid: string) => request<void>("DELETE", `${p(id)}/members/${uid}`),
  audit: (id: string, limit = 50, offset = 0) => request<Page<AuditEvent>>("GET", `${p(id)}/audit${q({ limit, offset })}`),
  tools: (verify: boolean) => request<{ adapters: Adapter[]; excluded_by_policy: string[]; deferred: string[]; verified: boolean }>("GET", `/tools${q({ verify: verify ? "true" : undefined })}`),
  users: () => request<User[]>("GET", "/users"),
  createUser: (b: { email: string; password: string; superuser: boolean }) => request<User>("POST", "/users", b),

  structure: (id: string) => request<Structure>("GET", `${p(id)}/insights/structure`),
  authInsight: (id: string) => request<AuthInsight>("GET", `${p(id)}/insights/auth`),
  owasp: (id: string) => request<OwaspMap>("GET", `${p(id)}/insights/owasp`),
  timeline: (id: string) => request<TimelineRow[]>("GET", `${p(id)}/insights/timeline`),
  compare: (id: string, base: string, other: string) => request<Comparison>("GET", `${p(id)}/insights/compare${q({ base, other })}`),
  drift: (id: string, import_id: string) => request<Drift>("GET", `${p(id)}/insights/drift${q({ import_id })}`),

  aiKinds: () => request<ProviderKind[]>("GET", "/ai/provider-kinds"),
  aiTasks: () => request<AiTask[]>("GET", "/ai/tasks"),
  aiRoutes: () => request<Record<string, string[]>>("GET", "/ai/routes"),
  aiProviders: () => request<Provider[]>("GET", "/ai/providers"),
  saveProvider: (key: string, b: ProviderInput) => request<Provider>("PUT", ai(key), b),
  deleteProvider: (key: string) => request<void>("DELETE", ai(key)),
  orderProviders: (order: string[]) => request<Provider[]>("PUT", "/ai/provider-order", { order }),
  checkProvider: (key: string) => request<HealthResult>("POST", `${ai(key)}/health`),
  testProvider: (key: string) => request<TestResult>("POST", `${ai(key)}/test`),
  providerChecks: (key: string) => request<ProviderCheck[]>("GET", `${ai(key)}/checks`),
  draftModels: (b: Pick<ProviderInput, "kind" | "base_url" | "key_env" | "config">) => request<ModelInfo[]>("POST", "/ai/provider-models", b),
  aiUsage: () => request<Usage>("GET", "/ai/usage"),
  aiExecutions: (f: Record<string, string | number | undefined>) => request<{ total: number; items: Execution[] }>("GET", `/ai/executions${q(f)}`),
  researchReviews: () => request<Review[]>("GET", "/ai/reviews"),
  decideResearchReview: (rid: string, accept: boolean) => request<Review>("POST", `/ai/reviews/${rid}/decision`, { accept }),

  aiStatus: (id: string) => request<AiStatus>("GET", `${p(id)}/ai/status`),
  setAiOptOut: (id: string, opt_out: boolean) => request<{ ai_opt_out: boolean }>("PUT", `${p(id)}/ai/opt-out`, { opt_out }),
  projectUsage: (id: string) => request<Usage>("GET", `${p(id)}/ai/usage`),
  ask: (id: string, question: string, conversation_id: string | null) => request<Conversation>("POST", `${p(id)}/ai/analyst`, { question, conversation_id }),
  conversations: (id: string) => request<ConversationBrief[]>("GET", `${p(id)}/ai/conversations`),
  conversation: (id: string, cid: string) => request<Conversation>("GET", `${p(id)}/ai/conversations/${cid}`),
  deleteConversation: (id: string, cid: string) => request<void>("DELETE", `${p(id)}/ai/conversations/${cid}`),
  analyzeEndpoints: (id: string) => request<TaskResponse>("POST", `${p(id)}/ai/endpoint-analysis`),
  reviews: (id: string) => request<{ ai_opt_out: boolean; items: Review[] }>("GET", `${p(id)}/ai/reviews`),
  decideReview: (id: string, rid: string, accept: boolean) => request<Review>("POST", `${p(id)}/ai/reviews/${rid}/decision`, { accept }),

  researchOverview: () => request<ResearchOverview>("GET", "/research/overview"),
  knowledge: (f: Record<string, string | number | undefined>) => request<Page<Knowledge>>("GET", `/research/knowledge${q(f)}`),
  knowledgeEntry: (kid: string) => request<KnowledgeDetail>("GET", `/research/knowledge/${encodeURIComponent(kid)}`),
  semanticSearch: (query: string) => request<{ items: Knowledge[] }>("GET", `/research/semantic/search${q({ q: query })}`),
  semanticIndex: () => request<SemanticStatus & { embedded: number; remaining: number }>("POST", "/research/semantic/index"),
  researchSources: () => request<{ sources: ResearchSource[]; not_implemented: Record<string, string>; recent_syncs: SyncRun[] }>("GET", "/research/sources"),
  configureSource: (key: string, b: { enabled?: boolean; acknowledge_authorization?: boolean; config?: Record<string, unknown> }) => request<ResearchSource>("PUT", `/research/sources/${key}`, b),
  syncSource: (key: string, limit: number) => request<SyncResult>("POST", `/research/sources/${key}/sync`, { limit }),
  syncRuns: () => request<SyncRun[]>("GET", "/research/syncs"),
  importResearch: (file: File, attribution: string) => {
    const fd = new FormData();
    fd.set("file", file); fd.set("acknowledge_authorization", "true"); fd.set("attribution", attribution);
    return request<SyncResult>("POST", "/research/import", fd);
  },
  extractResearch: (kid: string) => request<TaskResponse>("POST", `/research/knowledge/${encodeURIComponent(kid)}/ai-extraction`),
};
