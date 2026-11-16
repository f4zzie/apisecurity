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
  authorization_acknowledged_at: string | null; allow_private_cidrs: string[];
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
  parameters: Parameter[]; observations?: Observation[];
};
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
  endpoint: (id: string, eid: string) => request<Endpoint>("GET", `${p(id)}/endpoints/${eid}`),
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
};
