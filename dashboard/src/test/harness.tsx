import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, vi } from "vitest";
import { App } from "../App";
import { setToken } from "../api";

/** Shared fixtures and an in-memory API. A route without a mock answers 404, as the real one would. */
export const STATEMENT = "Security testing: NOT IMPLEMENTED / NOT RUN.";
export const st = { implemented: false, status: "not_implemented", run: false, statement: STATEMENT, detail: STATEMENT };
export const meta = {
  version: "0.1.0", mode: "reconnaissance", security_testing: st, report_formats: ["json", "html"], import_kinds: ["openapi", "har"],
  profiles: [{ name: "standard", description: "Probing and crawling.", adapters: ["apisec-crawler"], contacts_target: true, limits: { total_requests: 3000 } },
             { name: "passive", description: "Sends nothing.", adapters: ["dns"], contacts_target: false, limits: {} }],
  excluded_tools: ["amass", "nuclei"], deferred_adapters: ["zap"], user: { email: "ana@lab.test", is_superuser: false },
};
export const project = (role: string, authorised = true) => ({
  id: "p1", name: "Shop API", slug: "shop", description: "", role, authorization_acknowledged: authorised, authorization_statement: "Signed agreement 42",
  authorization_acknowledged_by: "ana@lab.test", authorization_acknowledged_at: "2026-11-01T10:00:00Z", allow_private_cidrs: [],
  counts: { targets: 1, scope_rules: 1, assets: 1, endpoints: 2, scans: 1, findings: 0 },
});
export const endpoint = {
  id: "e1", method: "GET", method_assumed: false, canonical_url: "https://api.example.com/v1/users/{id}", original_url: "https://api.example.com/v1/users/7",
  host: "api.example.com", path_template: "/v1/users/{id}", template_evidence: "sibling_values", api_type: "rest", classification: "validated",
  source_classification: "observed", validation_state: "live", confidence: 0.95, confidence_factors: ["validated: target returned a distinguishable response"],
  sources: ["katana", "har"], auth_requirements: [], response_fingerprints: { reason: "HTTP 200" }, deprecated: false, auth_class: "unknown", auth_class_description: "Nothing is recorded.", first_seen: "2026-11-01T10:00:00Z",
  last_seen: "2026-11-02T10:00:00Z", parameters: [{ name: "id", in: "path", required: true, type: null, value_classes: ["integer"], sources: ["katana"] }],
};
export const scan = (status: string) => ({
  id: "s1", profile: "standard", status, stage: "validation", stages: { scope_validation: "completed", security_testing: "skipped" }, config_hash: "a".repeat(64),
  started_at: "2026-11-02T10:00:00Z", finished_at: null, created_at: "2026-11-02T10:00:00Z", requested_by: "ana@lab.test", error: "",
  limitations: [STATEMENT + " Reconnaissance only.", "Adapters unavailable (tool not installed): gau"], stats: {}, cancel_requested: false, tool_versions: {},
  coverage: { endpoints_total: 2, endpoints_validated: 1, request_budget: { used: 40, limit: 3000 }, source_contribution: { katana: 2, har: 1 }, endpoints_by_validation_state: { live: 1, unvalidated: 1 } },
  adapters: [{ adapter: "katana", stage: "active_discovery", status: "completed", version: "1.8.0", events: 9, duration_ms: 1200, error: "" },
             { adapter: "gau", stage: "passive_discovery", status: "unavailable", version: "", events: 0, duration_ms: 0, error: "gau not found on PATH" }],
  security_testing: st,
});

export type Handler = (body: unknown, url: URL) => { status?: number; json?: unknown };
export const routes: Record<string, Handler> = {};
export const calls: { method: string; path: string; body: unknown; auth: string | null }[] = [];

beforeEach(() => {
  calls.length = 0;
  for (const k of Object.keys(routes)) delete routes[k];
  Object.assign(routes, {
    "GET /meta": () => ({ json: meta }),
    "GET /projects": () => ({ json: [project("analyst")] }),
    "GET /projects/p1": () => ({ json: project("analyst") }),
    "GET /projects/p1/scans": () => ({ json: { total: 1, limit: 25, offset: 0, items: [{ id: "s1", profile: "standard", status: "completed", stage: "coverage", requested_by: "ana@lab.test", created_at: "2026-11-02T10:00:00Z", started_at: null, finished_at: null, endpoints_total: 2, endpoints_validated: 1, requests_used: 40, error: "" }] } }),
    "GET /projects/p1/scans/s1": () => ({ json: scan("running") }),
    "GET /projects/p1/scans/s1/reports": () => ({ json: [] }),
    "GET /projects/p1/imports": () => ({ json: [] }),
    "GET /projects/p1/endpoints/facets": () => ({ json: { validation: { live: 1, unvalidated: 1 }, source: { katana: 2, har: 1 }, classification: { observed: 2 }, method: { GET: 2 } } }),
    "GET /projects/p1/endpoints": (_b: unknown, url: URL) => ({ json: { total: url.searchParams.get("validation") === "not_found" ? 0 : 1, limit: 50, offset: 0, items: url.searchParams.get("validation") === "not_found" ? [] : [endpoint] } }),
    "GET /projects/p1/endpoints/e1": () => ({ json: { ...endpoint, observations: [
      { source: "katana", classification: "observed", original_url: "https://api.example.com/v1/users/7", query: "", status_code: 200, observed_at: "2026-11-02T10:00:00Z", source_timestamp: null, scan_id: "s1", event: { kind: "url", url: null, method: "GET", raw: { tag: "a" }, content_hash: "abcdef0123456789" } },
      { source: "har", classification: "observed", original_url: "https://api.example.com/v1/users/9", query: "", status_code: 200, observed_at: "2026-11-01T10:00:00Z", source_timestamp: "2026-10-30T10:00:00Z", scan_id: null, event: null }] } }),
    "GET /projects/p1/insights/timeline": () => ({ json: [] }),
  } satisfies Record<string, Handler>);
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input, "http://localhost");
    const path = url.pathname.replace("/api/v1", "");
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : init?.body;
    calls.push({ method, path, body, auth: (init?.headers as Record<string, string>)?.Authorization ?? null });
    const h = routes[`${method} ${path}`];
    const r = h ? h(body, url) : { status: 404, json: { error: { code: "not_found", message: `no mock for ${method} ${path}`, details: {} } } };
    return new Response(r.json === undefined ? null : JSON.stringify(r.json), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
});

export const open = (path: string, authed = true) => {
  setToken(authed ? "apisec_test" : null);
  return render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
};
