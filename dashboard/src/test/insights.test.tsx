import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { calls, meta, open, project, routes, scan, st } from "./harness";

const brief = (id: string, path: string, over = {}) => ({ id, method: "GET", host: "api.example.com", path_template: path, validation_state: "live", auth_class: "open", ...over });
const s = (id: string, day: string) => ({ id, profile: "standard", status: "completed", created_at: `2026-12-${day}T10:00:00Z`, finished_at: null });
const summary = (id: string, day: string) => ({ ...s(id, day), stage: "", requested_by: "", started_at: null, endpoints_total: 1, endpoints_validated: 1, requests_used: 1, error: "" });

describe("structure", () => {
  it("shows the endpoints of the resource that is selected", async () => {
    const group = (name: string, id: string) => ({ id: `api.example.com|${name}`, host: "api.example.com", name, count: 1, methods: ["GET"], auth: { open: 1 }, endpoints: [brief(id, `/v1/${name}/{id}`)] });
    routes["GET /projects/p1/insights/structure"] = () => ({ json: { groups: [group("users", "e1"), group("orders", "e2")], shared_identifiers: [{ identifier: "userId", groups: ["api.example.com|users", "api.example.com|orders"] }] } });
    open("/p/p1/structure");
    const user = userEvent.setup();
    expect(await screen.findByRole("link", { name: "api.example.com/v1/users/{id}" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "orders, 1 endpoint" }));
    expect(screen.getByRole("link", { name: "api.example.com/v1/orders/{id}" })).toHaveAttribute("href", "/p/p1/endpoints/e2");
    expect(screen.getByText("userId")).toBeInTheDocument();
  });
});

describe("tables and the map", () => {
  const group = (name: string, count: number) => ({ id: `api.example.com|${name}`, host: "api.example.com", name, count, methods: ["GET"], auth: { open: count }, endpoints: Array.from({ length: count }, (_, i) => brief(`${name}${i}`, `/v1/${name}/${i}`)) });

  it("opens on the largest resource and keeps headings with cells when rows are stacked", async () => {
    routes["GET /projects/p1/insights/structure"] = () => ({ json: { groups: [group("health", 1), group("orders", 3)], shared_identifiers: [] } });
    open("/p/p1/structure");
    expect(await screen.findByRole("link", { name: "api.example.com/v1/orders/2" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "api.example.com/v1/health/0" })).not.toBeInTheDocument();
    expect(within(screen.getByRole("group", { name: "api.example.com" })).getByTitle("api.example.com")).toHaveTextContent("4 endpoints"); // not the number of resources
    const table = screen.getByRole("table"), heads = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    for (const row of within(table).getAllByRole("row").slice(1)) expect(within(row).getAllByRole("cell").map((c) => c.dataset.label)).toEqual(heads);
  });
});

describe("changes", () => {
  it("compares the two newest scans and repeats the API's caveats", async () => {
    routes["GET /projects/p1/scans"] = () => ({ json: { total: 2, limit: 100, offset: 0, items: [summary("s2", "02"), summary("s1", "01")] } });
    const asked: string[] = [];
    routes["GET /projects/p1/insights/compare"] = (_b, url) => {
      asked.push(url.search);
      return { json: { base: s("s1", "01"), other: s("s2", "02"), added: [brief("e2", "/v1/new")], missing: [brief("e1", "/v1/old")], status_changed: [], counts: { base: 1, other: 1, added: 1, missing: 1, status_changed: 0, common: 0 }, caveats: ["The profiles differ."], note: "Not seen again does not mean removed." } };
    };
    open("/p/p1/changes?view=compare");
    expect(await screen.findByText("The profiles differ.")).toBeInTheDocument();
    expect(screen.getByText("Not seen again does not mean removed.")).toBeInTheDocument();
    expect(asked).toEqual(["?base=s1&other=s2"]);
    // the newer scan as "earlier" is put the right way round instead of turning additions into losses
    await userEvent.setup().selectOptions(screen.getByLabelText("Earlier scan"), "s2");
    expect(await screen.findByText("Choose two different scans.")).toBeInTheDocument();
  });

  it("moves between tabs with the arrow keys", async () => {
    open("/p/p1/changes");
    const user = userEvent.setup();
    (await screen.findByRole("tab", { name: "Timeline" })).focus();
    await user.keyboard("{ArrowRight}{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Specification drift" })).toHaveFocus();
    expect(await screen.findByText("No OpenAPI document imported")).toBeInTheDocument();
  });
});

describe("coverage map", () => {
  it("says that nothing was tested and does not invent a count it cannot derive", async () => {
    routes["GET /projects/p1/insights/owasp"] = () => ({ json: { endpoints_total: 1, security_testing: st, note: "Nothing was tested.", categories: [
      { category: "API1:2023", title: "Broken Object Level Authorization", basis: "an identifier in the path", endpoints: 1, sample: [brief("e1", "/v1/users/{id}")], research_entries: 3, tested: false, why_unknown: "" },
      { category: "API10:2023", title: "Unsafe Consumption of APIs", basis: "", endpoints: null, sample: [], research_entries: 0, tested: false, why_unknown: "not visible from outside" }] } });
    routes["GET /projects/p1/insights/auth"] = () => ({ json: { classes: [], hosts: [], schemes: {}, review: [] } });
    open("/p/p1/coverage");
    const row = (await screen.findByText("API10")).closest("tr")!;
    expect(within(row).getByText("unknown")).toBeInTheDocument();
    expect(screen.getAllByText("not tested")).toHaveLength(2);
    expect(screen.getByRole("link", { name: "3" })).toHaveAttribute("href", "/research?owasp=API1%3A2023");
  });
});

describe("project isolation", () => {
  it("never shows one project's data under another while it loads or fails", async () => {
    routes["GET /projects/p2"] = () => ({ status: 404, json: { error: { code: "not_found", message: "project not found", details: {} } } });
    open("/p/p2");
    expect(await screen.findByRole("alert")).toHaveTextContent("project not found");
    expect(screen.queryByText("Shop API")).not.toBeInTheDocument();
  });

  it("keeps the shell and the notice when one page breaks", async () => {
    routes["GET /projects/p1/scans/s1"] = () => ({ json: { ...scan("completed"), limitations: null } });
    open("/p/p1/scans/s1");
    expect(await screen.findByText("This page could not be shown.")).toBeInTheDocument();
    expect(screen.getByRole("note")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Project" })).toBeInTheDocument();
  });
});

const entry = {
  id: "k1", key: "CVE-2026-1", title: "Object access without a check", severity: "high", cve_ids: ["CVE-2026-1"], ghsa_ids: [], cwe_ids: ["CWE-639"], owasp: ["API1:2023"], technologies: ["npm:shop"], state: "published", published_at: "2026-11-01T00:00:00Z", api_relevant: true,
};

describe("research", () => {
  const overview = { total: 1, severity: { high: 1 }, cwe: { "CWE-639": 1 }, owasp: [{ category: "API1:2023", title: "Broken Object Level Authorization", count: 1 }], semantic: { available: false, provider: "", model: "", entries: 1, withheld: 0, indexed: 0, ready: false, engine: "", reason: "No embedding model." } };

  it("filters from the URL and only links to web addresses", async () => {
    const asked: string[] = [];
    routes["GET /research/overview"] = () => ({ json: overview });
    routes["GET /research/knowledge"] = (_b, url) => { asked.push(url.searchParams.get("owasp") ?? ""); return { json: { total: 1, limit: 25, offset: 0, items: [entry] } }; };
    routes["GET /research/knowledge/k1"] = () => ({ json: { ...entry, summary: "Text", remediation: "Upgrade.", root_cause: "", preconditions: "", impact: "Orders leak.", affected_versions: [{ package: "npm:shop", range: "< 2", first_patched: "2.0.1" }], model_written: { impact: "small-7b" }, note: "",
      references: [{ url: "javascript:alert(1)", kind: "web", source: "x" }, { url: "https://example.org/a", kind: "web", source: "x" }], attribution: [] } });
    open("/research?owasp=API1%3A2023");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("link", { name: entry.title }));
    expect(asked[0]).toBe("API1:2023");
    expect(await screen.findByRole("link", { name: "https://example.org/a" })).toBeInTheDocument();
    expect(screen.getByText("npm:shop < 2, fixed in 2.0.1")).toBeInTheDocument();
    expect(screen.getByText("written by a model").closest("p")).toHaveTextContent("small-7b"); // never passed off as the source's words
    expect(screen.queryByRole("link", { name: /javascript/ })).not.toBeInTheDocument();
    expect(screen.getByText(/has not tested whether any of your targets are affected/)).toBeInTheDocument();
  });

  it("imports an export only after permission is confirmed", async () => {
    routes["GET /meta"] = () => ({ json: { ...meta, user: { email: "root@lab.test", is_superuser: true } } });
    routes["GET /research/overview"] = () => ({ json: overview });
    routes["GET /research/syncs"] = () => ({ json: [] });
    routes["GET /research/sources"] = () => ({ json: { not_implemented: {}, recent_syncs: [], sources: [{ key: "local-export", name: "Local export", kind: "file", url: "", license: "", terms_note: "", requires_authorization: true, authorization_acknowledged: false, enabled: false, last_sync_at: null, config: {} }] } });
    routes["POST /research/import"] = () => ({ status: 201, json: { source: "local-export", status: "completed", error: "", fetched: 1, created: 1, updated: 0, deduplicated: 0, unchanged: 0 } });
    open("/research?view=sources");
    const user = userEvent.setup();
    await user.upload(await screen.findByLabelText(/JSON export/), new File(["[]"], "e.json", { type: "application/json" }));
    await user.type(screen.getByLabelText("Attribution"), "Own reports");
    expect(screen.getByRole("button", { name: "Import" })).toBeDisabled();
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText("1 read, 1 new, 0 updated.")).toBeInTheDocument();
    expect(screen.getByRole("checkbox")).not.toBeChecked(); // permission is given per file
    expect(screen.getByLabelText("Attribution")).toHaveValue("");
    expect((calls.find((c) => c.path === "/research/import")?.body as FormData).get("acknowledge_authorization")).toBe("true");
  });
});

describe("research limits", () => {
  const semantic = { available: true, provider: "stub-remote", model: "stub-embedding", entries: 4, withheld: 2, indexed: 4, ready: true, engine: "in-process", reason: "" };
  const sources = (over = {}) => {
    routes["GET /meta"] = () => ({ json: { ...meta, user: { email: "root@lab.test", is_superuser: true } } });
    routes["GET /research/overview"] = () => ({ json: { total: 6, severity: {}, cwe: {}, owasp: [], semantic: { ...semantic, ...over } } });
    routes["GET /research/syncs"] = () => ({ json: [] });
    routes["GET /research/sources"] = () => ({ json: { not_implemented: {}, recent_syncs: [], sources: [{ key: "local-export", name: "Local export", kind: "file", url: "", license: "", terms_note: "", requires_authorization: true, authorization_acknowledged: false, enabled: false, last_sync_at: null, config: {} }] } });
  };

  it("says how many private entries a remote provider does not get", async () => {
    sources();
    open("/research?view=sources");
    expect(await screen.findByText(/4 of 4 entries indexed/)).toHaveTextContent("2 imported entries are private, not sent to this remote provider and not found this way.");
  });

  it("says nothing about private entries when none is withheld", async () => {
    sources({ entries: 6, withheld: 0 });
    open("/research?view=sources");
    expect(await screen.findByText(/4 of 6 entries indexed/)).not.toHaveTextContent("private");
  });

  it("shows why the API refused an import and drops the note of the one before", async () => {
    sources();
    const refusal = "the file holds more than 5000 reports; split it so that none is left out unnoticed";
    routes["POST /research/import"] = () => ({ status: 201, json: { source: "local-export", status: "completed", error: "", fetched: 1, created: 1, updated: 0, deduplicated: 0, unchanged: 0 } });
    open("/research?view=sources");
    const user = userEvent.setup();
    const send = async () => {
      await user.upload(await screen.findByLabelText(/JSON export/), new File(["[]"], "e.json", { type: "application/json" }));
      await user.type(screen.getByLabelText("Attribution"), "Own reports");
      await user.click(screen.getByRole("checkbox"));
      await user.click(screen.getByRole("button", { name: "Import" }));
    };
    await send();
    expect(await screen.findByText("1 read, 1 new, 0 updated.")).toBeInTheDocument();
    routes["POST /research/import"] = () => ({ status: 422, json: { error: { code: "validation_failed", message: refusal, details: {} } } });
    await send();
    expect(await screen.findByRole("alert")).toHaveTextContent(refusal);
    expect(screen.queryByText("1 read, 1 new, 0 updated.")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Attribution")).toHaveValue("Own reports"); // nothing typed is lost
  });
});

describe("loading", () => {
  it("lets a slow answer arrive although polling is faster", async () => {
    let asked = 0;
    const fast = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
      if (input.endsWith("/scans/s1")) { asked++; await new Promise((r) => setTimeout(r, 3500)); }
      return fast(input, init);
    });
    open("/p/p1/scans/s1");
    expect(await screen.findByText("40 / 3000", {}, { timeout: 7000 })).toBeInTheDocument();
    expect(asked).toBe(1);
  });
});

describe("administration", () => {
  it("shows members and the audit log to project admins only", async () => {
    routes["GET /projects/p1/members"] = () => ({ json: [{ user_id: "u1", email: "ana@lab.test", role: "analyst" }] });
    open("/p/p1/team");
    expect(await screen.findByRole("cell", { name: "ana@lab.test" })).toBeInTheDocument();
    expect(screen.queryByText("Audit log")).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.endsWith("/audit"))).toBe(false);
  });

  it("shows audit detail as text, not as raw JSON", async () => {
    routes["GET /projects/p1"] = () => ({ json: project("admin") });
    routes["GET /projects/p1/members"] = () => ({ json: [] });
    routes["GET /projects/p1/ai/usage"] = () => ({ json: { recent: [], daily: [], totals: [] } });
    routes["GET /projects/p1/audit"] = () => ({ json: { total: 1, limit: 25, offset: 0, items: [{ id: "a1", at: "2026-12-01T10:00:00Z", actor: "ana@lab.test", action: "scan.create", resource_type: "scan", resource_id: "s1", detail: { profile: "standard" } }] } });
    open("/p/p1/team");
    expect(await screen.findByRole("cell", { name: "profile: standard" })).toBeInTheDocument();
  });

  it("states the ports a rule really covers and sends none with a URL prefix", async () => {
    const rule = (id: string, action: string, kind: string, pattern: string, ports: number[] = []) => ({ id, action, kind, pattern, ports, any_port: false });
    routes["GET /projects/p1"] = () => ({ json: project("admin") });
    routes["GET /projects/p1/targets"] = () => ({ json: [] });
    routes["GET /projects/p1/scope"] = () => ({ json: { allow_private_cidrs: [], rules: [rule("r1", "include", "domain", "a.lab.test"), rule("r2", "exclude", "domain", "b.lab.test"), rule("r3", "exclude", "url_prefix", "https://a.lab.test:8443/x"), rule("r4", "include", "domain", "c.lab.test", [8443])] } });
    routes["POST /projects/p1/scope/rules"] = () => ({ status: 201, json: {} });
    open("/p/p1/scope");
    const user = userEvent.setup();
    const cell = async (pattern: string) => (await screen.findByText(pattern)).closest("tr")!.cells[3].textContent;
    expect([await cell("a.lab.test"), await cell("b.lab.test"), await cell("https://a.lab.test:8443/x"), await cell("c.lab.test")]).toEqual(["80, 443", "any", "as in the URL", "8443"]);
    await user.type(screen.getByLabelText("Ports"), "9000");
    await user.selectOptions(screen.getByLabelText("Kind"), "url_prefix");
    expect(screen.queryByLabelText("Ports")).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Pattern"), "https://a.lab.test:8443/y");
    await user.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ kind: "url_prefix", ports: [] }));
  });

  it("creates users and reports detected tools", async () => {
    routes["GET /meta"] = () => ({ json: { ...meta, user: { email: "root@lab.test", is_superuser: true } } });
    routes["GET /users"] = () => ({ json: [{ id: "u1", email: "root@lab.test", is_active: true, is_superuser: true }] });
    routes["POST /users"] = () => ({ status: 201, json: {} });
    routes["GET /tools"] = () => ({ json: { verified: false, adapters: [], excluded_by_policy: ["amass"], deferred: ["zap"] } });
    open("/users");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("E-mail"), "new@lab.test");
    await user.type(screen.getByLabelText(/Initial password/), "long-enough-pass");
    expect(screen.getByRole("checkbox")).not.toBeChecked();
    await user.click(screen.getByRole("button", { name: "Create user" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ email: "new@lab.test", password: "long-enough-pass", superuser: false }));
    await user.click(screen.getByRole("link", { name: "Integrations" }));
    expect(await screen.findByText(/amass/)).toBeInTheDocument();
  });

  it("offers project settings to the right role on the overview", async () => {
    routes["GET /projects/p1"] = () => ({ json: project("admin", false) });
    open("/p/p1");
    expect(await screen.findByLabelText(/Authorisation statement/)).toBeInTheDocument();
  });
});
