import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { calls, meta, open, project, routes } from "./harness";

const kind = (over: object) => ({
  kind: "openai_compatible", title: "OpenAI-compatible (any base URL)", default_base_url: "", requires_key: true, key_env_hint: "", requires_model: true, requires_base_url: true,
  endpoint_path: "/chat/completions", gateway_options: true, openai_style: true, local: false, structured_output: "json_schema", streaming: true, embeddings: true, ...over,
});
const kinds = [kind({}), kind({ kind: "anthropic", title: "Anthropic", key_env_hint: "ANTHROPIC_API_KEY", requires_model: false, requires_base_url: false, endpoint_path: "", gateway_options: false, openai_style: false, embeddings: false })];
const provider = (key: string, over: object = {}) => ({
  key, kind: "openai_compatible", model: "vendor/large", base_url: "https://gw.example/v1", key_env: "GATEWAY_KEY", key_present: true, missing_env: [], via_outbound_proxy: false, enabled: true, priority: 10,
  tasks: [], config: { headers_env: { "X-Tenant": "TENANT_ID" }, timeout: 30 }, effective_model: "vendor/large", last_check: null, last_call: null,
  capabilities: { context_window: { value: 128000, source: "provider" }, max_output_tokens: { value: null, source: "unknown" }, structured_output: { value: "json_schema", source: "api" }, streaming: { value: true, source: "api" }, embeddings: { value: null, source: "unknown" } }, ...over,
});
const tasks = [{ name: "analyst_chat", description: "Answers questions", status: "available", reason: "" }, { name: "finding_analysis", description: "Explains findings", status: "not_implemented", reason: "There are no findings." }];

describe("AI models", () => {
  beforeEach(() => {
    routes["GET /meta"] = () => ({ json: { ...meta, user: { email: "root@lab.test", is_superuser: true } } });
    routes["GET /ai/provider-kinds"] = () => ({ json: kinds });
    routes["GET /ai/providers"] = () => ({ json: [provider("first"), provider("second", { missing_env: ["GATEWAY_KEY"] })] });
    routes["GET /ai/tasks"] = () => ({ json: tasks });
    routes["GET /ai/routes"] = () => ({ json: { analyst_chat: ["first", "second"] } });
  });

  it("adds a third-party provider by base URL and only ever sends variable names", async () => {
    routes["POST /ai/provider-models"] = () => ({ json: [{ id: "vendor/large", context_window: 131072, max_output_tokens: null, structured_output: null }] });
    routes["PUT /ai/providers/team-gateway"] = () => ({ json: provider("team-gateway") });
    open("/ai");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Add provider" }));
    await user.type(screen.getByLabelText(/^Name/), "team-gateway");
    await user.type(screen.getByLabelText(/^Base URL/), "https://llm.example/v1");
    await user.type(screen.getByLabelText(/^API key variable/), "TEAM_KEY");
    await user.click(screen.getByRole("button", { name: "Load models" }));
    expect(await screen.findByText("1 models offered by the provider.")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Model/), "vendor/large");
    await user.selectOptions(screen.getByLabelText(/^Send the key as/), "x-api-key");
    await user.type(screen.getByLabelText(/^Context window/), "32000");
    await user.click(screen.getByRole("button", { name: "Add header" }));
    await user.type(screen.getByLabelText("Header 1 name"), "X-Tenant");
    await user.type(screen.getByLabelText("Header 1 variable"), "TENANT_ID");
    await user.click(screen.getByRole("button", { name: "Add provider" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      kind: "openai_compatible", model: "vendor/large", base_url: "https://llm.example/v1", key_env: "TEAM_KEY", enabled: true, priority: 100, tasks: [],
      config: { auth_header: "x-api-key", context_window: 32000, headers_env: { "X-Tenant": "TENANT_ID" } },
    }));
  });

  it("keeps every option when a provider is edited", async () => {
    routes["PUT /ai/providers/first"] = () => ({ json: provider("first") });
    open("/ai");
    const user = userEvent.setup();
    await user.click(within(await screen.findByRole("article", { name: "first" })).getByRole("button", { name: "Edit" }));
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({ config: { headers_env: { "X-Tenant": "TENANT_ID" }, timeout: 30 }, priority: 10 }));
  });

  it("reorders fallbacks, names missing credentials and shows a failed check", async () => {
    routes["PUT /ai/provider-order"] = () => ({ json: [] });
    routes["POST /ai/providers/first/health"] = () => ({ json: { key: "first", ok: false, error: "connection refused", duration_ms: 12 } });
    open("/ai");
    const user = userEvent.setup();
    expect(await screen.findByText("credential missing")).toBeInTheDocument();
    expect(await screen.findByText(/Not implemented. There are no findings/)).toBeInTheDocument();
    await user.click(within(screen.getByRole("article", { name: "first" })).getByRole("button", { name: "Check" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("connection refused");
    await user.click(screen.getByRole("button", { name: "Move second up" }));
    await waitFor(() => expect(calls.find((c) => c.path === "/ai/provider-order")?.body).toEqual({ order: ["second", "first"] }));
  });

  it("never presents an unknown cost as zero", async () => {
    routes["GET /ai/usage"] = () => ({ json: { recent: [], daily: [{ day: "2026-12-01", calls: 2, failed: 1, input_tokens: 100, output_tokens: 20 }],
      totals: [{ provider: "first", task: "analyst_chat", status: "ok", calls: 2, input_tokens: 100, output_tokens: 20, calls_without_usage: 0, calls_with_unknown_cost: 2, cost_usd: null, cost_known_part_usd: 0, cost_measured_usd: 0, cost_estimated_usd: 0 }] } });
    open("/ai?view=usage");
    expect(await screen.findByText("2 calls have no known cost")).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "unknown" })).toBeInTheDocument();
    expect(screen.getByText("2 calls, 1 failed").closest("tr")).toHaveTextContent("120");
  });

  it("says that tokens were not reported instead of showing zero", async () => {
    routes["GET /ai/usage"] = () => ({ json: { recent: [], daily: [],
      totals: [{ provider: "first", task: "analyst_chat", status: "error", calls: 3, input_tokens: 0, output_tokens: 0, calls_without_usage: 3, calls_with_unknown_cost: 3, cost_usd: null, cost_known_part_usd: 0, cost_measured_usd: 0, cost_estimated_usd: 0 }] } });
    open("/ai?view=usage");
    expect(await screen.findAllByRole("cell", { name: "not reported" })).toHaveLength(2);
    expect(screen.getByText("Known cost").parentElement).toHaveTextContent("unknown");
  });

  it("is closed to people who are not administrators", async () => {
    routes["GET /meta"] = () => ({ json: meta });
    open("/ai");
    expect(await screen.findByText("Administrators only")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "AI models" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith("/ai/"))).toBe(false);
  });
});

const answer = {
  id: "c1", title: "Open endpoints", created_at: "2026-12-01T10:00:00Z", updated_at: "2026-12-01T10:00:00Z", project: { id: "p1", name: "Shop API" }, note: "",
  messages: [
    { id: "m1", role: "user", status: "ok", content: "What is open?", created_at: "2026-12-01T10:00:00Z", provider: "", model: "", facts: [], hypotheses: [], gaps: [], records: {}, sent: {}, attempts: [], redactions: 0 },
    { id: "m2", role: "assistant", status: "ok", content: "One endpoint answered. <img src=x onerror=alert(1)>", created_at: "2026-12-01T10:00:01Z", provider: "local", model: "small-7b",
      facts: [{ statement: "GET /v1/users/{id} is live.", refs: ["e1"] }], hypotheses: [{ statement: "It may be public on purpose.", refs: [], verify: "Ask the owner." }], gaps: ["No response bodies are stored."],
      records: { e1: { type: "endpoint", id: "e1", label: "GET /v1/users/{id}" } }, sent: { endpoints: 2 }, attempts: [{ provider: "first", status: "error", error: "timed out" }, { provider: "local", status: "ok", error: "" }], redactions: 1 },
  ],
};

describe("analyst", () => {
  beforeEach(() => {
    routes["GET /projects/p1/ai/status"] = () => ({ json: { ai_opt_out: false, ready: true, tasks: { analyst_chat: true, endpoint_analysis: true } } });
    routes["GET /projects/p1/ai/conversations"] = () => ({ json: [] });
  });

  it("separates facts from hypotheses, links the records and names the model that answered", async () => {
    routes["POST /projects/p1/ai/analyst"] = () => ({ json: answer });
    open("/p/p1/analyst");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Question"), "What is open?{Enter}");
    const a = await screen.findByRole("article", { name: "Answer" });
    expect(within(a).getByText("From the records")).toBeInTheDocument();
    expect(within(a).getByRole("link", { name: "GET /v1/users/{id}" })).toHaveAttribute("href", "/p/p1/endpoints/e1");
    expect(within(a).getByText("Unconfirmed")).toBeInTheDocument();
    expect(within(a).getByText(/Answered by small-7b \(local\)/)).toBeInTheDocument();
    expect(within(a).getByText(/first: error. timed out/)).toBeInTheDocument();
    expect(a.querySelector("img")).toBeNull(); // model output is text, never markup
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ question: "What is open?", conversation_id: null });
  });

  it("keeps the question when the request fails", async () => {
    routes["POST /projects/p1/ai/analyst"] = () => ({ status: 422, json: { error: { code: "validation_failed", message: "no enabled AI provider", details: {} } } });
    open("/p/p1/analyst");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Question"), "What is open?");
    await user.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("no enabled AI provider");
    expect(screen.getByLabelText("Question")).toHaveValue("What is open?");
  });

  it("keeps a draft while another tab is open, and says why no model answered", async () => {
    const [question, reply] = answer.messages;
    routes["GET /projects/p1/ai/reviews"] = () => ({ json: { ai_opt_out: false, items: [] } });
    routes["POST /projects/p1/ai/analyst"] = () => ({ json: { ...answer, messages: [question, { ...reply, status: "failed", content: "", model: "", facts: [], hypotheses: [], attempts: [{ provider: "first", status: "error", error: "timed out" }] }] } });
    open("/p/p1/analyst");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Question"), "What is open?");
    await user.click(screen.getByRole("tab", { name: "Suggestions" }));
    await user.click(screen.getByRole("tab", { name: "Conversations" }));
    expect(screen.getByLabelText("Question")).toHaveValue("What is open?");
    await user.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByText(/first: error. timed out/)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Ask again" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([{ question: "What is open?", conversation_id: null }, { question: "What is open?", conversation_id: "c1" }]));
  });

  it("cannot ask when the project has opted out, and only admins can change that", async () => {
    routes["GET /projects/p1/ai/status"] = () => ({ json: { ai_opt_out: true, ready: true, tasks: {} } });
    open("/p/p1/analyst");
    expect(await screen.findByText(/AI is turned off for this project/)).toBeInTheDocument();
    expect(screen.getByLabelText("Question")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Allow AI for this project" })).not.toBeInTheDocument();
  });

  it("does not let viewers send project data to a model", async () => {
    routes["GET /projects/p1"] = () => ({ json: project("viewer") });
    open("/p/p1/analyst");
    expect(await screen.findByText("Analyst role needed")).toBeInTheDocument();
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
  });

  it("asks for a person's decision on a suggestion", async () => {
    routes["GET /projects/p1/ai/reviews"] = () => ({ json: { ai_opt_out: false, items: [{ id: "r1", task: "endpoint_analysis", provider: "local", model: "small-7b", status: "suggestion", reviewed_by: "", created_at: "2026-12-01T10:00:00Z", subject: null, endpoints: { e1: "GET api.example.com/v1/users/{id}" }, result: { groups: [{ name: "Users", endpoint_ids: ["e1", "gone"] }] }, note: "" }] } });
    routes["POST /projects/p1/ai/reviews/r1/decision"] = () => ({ json: {} });
    open("/p/p1/analyst");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Suggestions" }));
    expect(await screen.findByRole("link", { name: "GET api.example.com/v1/users/{id}" })).toHaveAttribute("href", "/p/p1/endpoints/e1");
    expect(screen.getByText("no longer in the inventory")).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "Reject" }));
    await waitFor(() => expect(calls.find((c) => c.path.endsWith("/decision"))?.body).toEqual({ accept: false }));
  });
});
