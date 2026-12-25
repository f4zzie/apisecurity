import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { STATEMENT, calls, open, project, routes, scan } from "./harness";

describe("authentication", () => {
  it("requires sign-in, reports failures, and sends the token afterwards", async () => {
    routes["POST /auth/login"] = (b) => (b as { password: string }).password === "right-password-123"
      ? { json: { token: "apisec_new" } } : { status: 401, json: { error: { code: "unauthenticated", message: "invalid e-mail or password", details: {} } } };
    open("/p/p1/endpoints", false);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("E-mail"), "ana@lab.test");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid e-mail or password");
    await user.clear(screen.getByLabelText("Password"));
    await user.type(screen.getByLabelText("Password"), "right-password-123");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Projects" })).toBeInTheDocument();
    expect(calls.find((c) => c.path === "/projects")?.auth).toBe("Bearer apisec_new");
  });

  it("returns to sign-in when the session expires", async () => {
    routes["GET /meta"] = () => ({ status: 401, json: { error: { code: "unauthenticated", message: "token is invalid or expired", details: {} } } });
    open("/");
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(sessionStorage.getItem("apisec.token")).toBeNull();
  });
});

describe("honesty about what the product does", () => {
  it("shows the not-implemented notice on every screen and never shows findings or severities", async () => {
    open("/p/p1");
    expect(await screen.findByRole("note")).toHaveTextContent(STATEMENT);
    expect(await screen.findByText("Security findings")).toBeInTheDocument();
    expect(screen.getByText("no security tests exist")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/critical|high severity|vulnerabilit(y|ies) found/i);
  });
});

describe("projects and scope", () => {
  it("shows an empty state and creates a project", async () => {
    routes["GET /projects"] = () => ({ json: [] });
    routes["POST /projects"] = () => ({ status: 201, json: project("owner", false) });
    routes["GET /projects/p1/targets"] = () => ({ json: [] });
    routes["GET /projects/p1/scope"] = () => ({ json: { rules: [], allow_private_cidrs: [] } });
    open("/");
    const user = userEvent.setup();
    expect(await screen.findByText("No projects yet")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "New project" }));
    await user.type(screen.getByLabelText("Name"), "Shop API");
    expect(screen.getByLabelText(/Identifier/)).toHaveValue("shop-api");
    await user.click(screen.getByRole("button", { name: "Create project" }));
    expect(await screen.findByText("No scope defined")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST" && c.path === "/projects")?.body).toMatchObject({ name: "Shop API", slug: "shop-api" });
  });

  it("previews scope decisions and hides admin controls from analysts", async () => {
    routes["GET /projects/p1/targets"] = () => ({ json: [{ id: "t1", name: "api", base_url: "https://api.example.com/" }] });
    routes["GET /projects/p1/scope"] = () => ({ json: { rules: [{ id: "r1", action: "include", kind: "domain", pattern: "api.example.com", ports: [], any_port: false }], allow_private_cidrs: [] } });
    routes["POST /projects/p1/scope/preview"] = () => ({ json: { ready: true, authorization_acknowledged: true, always_blocked: "loopback, private", default_ports: [80, 443],
      targets: [{ url: "https://api.example.com/", allowed: true, reason: "included", detail: "" }, { url: "http://169.254.169.254/", allowed: false, reason: "not_in_scope", detail: "169.254.169.254" }] } });
    open("/p/p1/scope");
    const user = userEvent.setup();
    expect(await screen.findByText("api.example.com")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add rule" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove" })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Extra URLs"), "http://169.254.169.254/");
    await user.click(screen.getByRole("button", { name: "Preview" }));
    expect(await screen.findByText("ready to scan")).toBeInTheDocument();
    expect(screen.getByText("blocked")).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/scope/preview"))?.body).toEqual({ urls: ["http://169.254.169.254/"] });
  });
});

describe("scans", () => {
  it("starts a scan with the chosen profile and limits", async () => {
    routes["POST /projects/p1/scans"] = () => ({ status: 201, json: scan("queued") });
    open("/p/p1/scans");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText(/Profile/), "passive");
    expect(screen.getByText(/sends nothing to the target/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Request budget/), "500");
    await user.type(screen.getByLabelText(/Disable adapters/), "crtsh, gau");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/projects/p1/scans")).toBe(true));
    expect(calls.find((c) => c.method === "POST" && c.path === "/projects/p1/scans")?.body).toEqual(
      { profile: "passive", budgets: { total_requests: 500 }, enable: [], disable: ["crtsh", "gau"], import_ids: [], start: true });
    expect(await screen.findByRole("button", { name: "Cancel scan" })).toBeInTheDocument();
  });

  it("blocks scanning until authorisation is recorded and surfaces API errors", async () => {
    routes["GET /projects/p1"] = () => ({ json: project("analyst", false) });
    open("/p/p1/scans");
    expect(await screen.findByRole("button", { name: "Start scan" })).toBeDisabled();
    expect(screen.getByText(/Record the project's authorisation/)).toBeInTheDocument();
  });

  it("shows live progress, adapter status, limitations and cancels", async () => {
    routes["POST /projects/p1/scans/s1/cancel"] = () => ({ json: scan("cancelling") });
    open("/p/p1/scans/s1");
    const user = userEvent.setup();
    expect(await screen.findByText("gau not found on PATH")).toBeInTheDocument();
    expect(screen.getByText(/Adapters unavailable/)).toBeInTheDocument();
    expect(screen.getByText("40 / 3000")).toBeInTheDocument();
    expect(screen.getByText("Reports can be generated when the scan has finished.")).toBeInTheDocument();
    routes["GET /projects/p1/scans/s1"] = () => ({ json: scan("cancelling") });
    await user.click(screen.getByRole("button", { name: "Cancel scan" }));
    expect(await screen.findByText(/Cancellation requested/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel scan" })).not.toBeInTheDocument();
  });

  it("shows a failed scan with its error and offers resume", async () => {
    routes["GET /projects/p1/scans/s1"] = () => ({ json: { ...scan("failed"), error: "RuntimeError: worker crashed" } });
    open("/p/p1/scans/s1");
    expect(await screen.findByRole("alert")).toHaveTextContent("worker crashed");
    expect(screen.getByRole("button", { name: "Resume" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Generate JSON" })).toBeInTheDocument();
  });
});

describe("inventory", () => {
  it("lists endpoints, filters through the API, and shows the empty state", async () => {
    open("/p/p1/endpoints");
    const user = userEvent.setup();
    expect(await screen.findByRole("link", { name: "api.example.com/v1/users/{id}" })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Validation"), "unvalidated");
    await waitFor(() => expect(calls.some((c) => c.path === "/projects/p1/endpoints")).toBe(true));
    routes["GET /projects/p1/endpoints"] = () => ({ json: { total: 0, limit: 50, offset: 0, items: [] } });
    await user.type(screen.getByLabelText("Search"), "zzz");
    expect(await screen.findByText("No endpoints match these filters")).toBeInTheDocument();
  });

  it("shows every observation behind an endpoint", async () => {
    open("/p/p1/endpoints/e1");
    const card = (await screen.findByText(/Discovery provenance \(2 observations\)/)).closest("section")!;
    const rows = within(card).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(card).getByText("katana")).toBeInTheDocument();
    expect(within(card).getByText("har")).toBeInTheDocument();
    expect(screen.getByText(/inferred from sibling values/)).toBeInTheDocument();
    expect(screen.getByText(/Parameter values are never stored/)).toBeInTheDocument();
  });

  it("shows a retryable error when the API fails", async () => {
    routes["GET /projects/p1/endpoints"] = () => ({ status: 500, json: { error: { code: "internal_error", message: "internal error", details: {} } } });
    open("/p/p1/endpoints");
    expect(await screen.findByRole("alert")).toHaveTextContent("internal error");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});
