import { useState } from "react";
import { useOutletContext, useSearchParams } from "react-router-dom";
import { api, type Execution, type Provider, type ProviderKind } from "../api";
import type { ShellContext } from "../App";
import {
  Async, Bars, Card, Columns, Confirm, Empty, ErrorNote, PageHead, Pager, Pill, Stat, TabPanel, Table, Tabs, fmtMs, fmtNum, fmtTime, useAction, useLoad, words,
} from "../ui";
import { ProviderForm } from "./ProviderForm";

type View = "providers" | "usage" | "history";

export function AiControl() {
  const { meta } = useOutletContext<ShellContext>();
  const [params, setParams] = useSearchParams();
  const wanted = params.get("view");
  const view: View = wanted === "usage" || wanted === "history" ? wanted : "providers";
  if (!meta.user.is_superuser) return <div className="page"><Empty title="Administrators only">Model providers are shared by every project, so only an administrator can see or change them.</Empty></div>;
  return (
    <div className="page">
      <PageHead title="AI models" lead="Which models APIsec may ask, in what order, and what they have cost. Models only make suggestions; they cannot start scans, change scope or contact a target." />
      <Tabs label="AI models" value={view} onChange={(v) => setParams({ view: v }, { replace: true })}
        tabs={[{ key: "providers", label: "Providers" }, { key: "usage", label: "Usage and cost" }, { key: "history", label: "Model calls" }]} />
      <TabPanel of={view}>
        {view === "providers" ? <Providers /> : view === "usage" ? <UsageView /> : <History />}
      </TabPanel>
    </div>
  );
}

function Providers() {
  const kinds = useLoad(() => api.aiKinds(), []);
  const providers = useLoad(() => api.aiProviders(), []);
  const routes = useLoad(() => api.aiRoutes(), []);
  const tasks = useLoad(() => api.aiTasks(), []);
  const [editing, setEditing] = useState<string | null>(null); // "" is a new provider
  const order = useAction();
  const reload = async () => { await Promise.all([providers.reload(), routes.reload()]); };
  const list = providers.data ?? [];
  const move = async (i: number, by: number) => {
    const keys = list.map((p) => p.key);
    [keys[i], keys[i + by]] = [keys[i + by], keys[i]];
    await order.run(async () => { await api.orderProviders(keys); await reload(); }); // buttons stay off until the new order is here
  };
  return (
    <Async state={kinds}>
      {(k) => (
        <>
          {editing === "" ? (
            <Card title="Add a provider"><ProviderForm kinds={k} tasks={tasks.data ?? []} taken={list.map((p) => p.key)} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} /></Card>
          ) : <div><button className="btn primary" onClick={() => setEditing("")}>Add provider</button></div>}
          <ErrorNote error={order.error} />
          <Async state={providers}>
            {(items) => items.length === 0 ? (
              <Card><Empty title="No provider configured">Add a hosted model, a third-party gateway by its base URL, or a model running on your own machine. Everything outside the AI features works without one.</Empty></Card>
            ) : (
              <section className="card list" aria-label="Providers">
                {items.map((p, i) => editing === p.key
                  ? <div key={p.key} className="card-body"><ProviderForm kinds={k} tasks={tasks.data ?? []} taken={[]} existing={p} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} /></div>
                  : <ProviderRow key={p.key} p={p} kind={k.find((x) => x.kind === p.kind)} rank={i + 1} busy={order.pending} onEdit={() => setEditing(p.key)} onChanged={reload}
                      up={i > 0 && !order.pending ? () => move(i, -1) : undefined} down={i < items.length - 1 && !order.pending ? () => move(i, 1) : undefined} />)}
              </section>
            )}
          </Async>
          <Card title="Who answers what">
            <p className="muted">Providers are tried from left to right. The next one is used when a call fails, times out, or returns output that does not match the required structure.</p>
            <Async state={tasks}>
              {(ts) => <Async state={routes}>{(order) => (
                <Table><thead><tr><th>Task</th><th>Order</th></tr></thead>
                  <tbody>{ts.map((t) => {
                    const chain = order[t.name] ?? [];
                    return (
                      <tr key={t.name}><td><strong>{words(t.name)}</strong><div className="muted small">{t.description}</div></td>
                        <td>{t.status !== "available" ? <span className="muted">Not implemented{t.reason && t.reason !== "not implemented" && `: ${t.reason}`}.</span> : chain.length === 0 ? <Pill value="no provider" tone="warn" /> : <span className="chain">{chain.map((c, i) => <span key={c} className="chain">{i > 0 && <span className="muted">then</span>}<code>{c}</code></span>)}</span>}</td></tr>
                    );
                  })}</tbody></Table>
              )}</Async>}
            </Async>
          </Card>
        </>
      )}
    </Async>
  );
}

const from = { operator: "set by you", provider: "reported by the provider", api: "documented for this API", unknown: "" };

function ProviderRow({ p, kind, rank, up, down, onEdit, onChanged, busy }: {
  p: Provider; kind?: ProviderKind; rank: number; up?: () => void; down?: () => void; onEdit: () => void; onChanged: () => Promise<void>; busy: boolean;
}) {
  const action = useAction();
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const check = () => action.run(async () => {
    const r = await api.checkProvider(p.key);
    setResult({ ok: r.ok, text: r.ok ? `Reachable in ${fmtMs(r.duration_ms)}. ${r.model_listed === false ? "The configured model is not in the provider's list." : r.note ?? ""}` : r.error ?? "The check failed." });
    await onChanged();
  });
  const test = () => action.run(async () => {
    const r = await api.testProvider(p.key);
    setResult({ ok: r.ok, text: r.ok ? `${r.model || p.effective_model} returned valid structured output in ${fmtMs(r.duration_ms)}, ${r.input_tokens ?? "?"} tokens in and ${r.output_tokens ?? "?"} out.` : r.error });
    await onChanged();
  });
  const toggle = () => action.run(async () => {
    const { kind: k, model, base_url, key_env, priority, tasks, config } = p;
    await api.saveProvider(p.key, { kind: k, model, base_url, key_env, enabled: !p.enabled, priority, tasks, config });
    await onChanged();
  });
  const c = p.capabilities;
  return (
    <article className={`provider ${p.enabled ? "" : "off"}`} aria-label={p.key}>
      <div className="rank">
        <button className="btn small icon-only" aria-label={`Move ${p.key} up`} disabled={!up} onClick={up}>↑</button>{rank}
        <button className="btn small icon-only" aria-label={`Move ${p.key} down`} disabled={!down} onClick={down}>↓</button>
      </div>
      <div>
        <h2>{p.key}
          {!p.enabled ? <Pill value="disabled" tone="muted" /> : !p.last_check ? <Pill value="not checked" tone="" /> : <Pill value={p.last_check.ok ? "reachable" : "unreachable"} tone={p.last_check.ok ? "ok" : "bad"} />}
          {p.missing_env.length > 0 && <Pill value="credential missing" tone="warn" />}
        </h2>
        <div className="wrap"><code>{p.effective_model || "no model"}</code> <span className="muted">{kind?.title ?? p.kind}{p.base_url && `, ${p.base_url}`}</span></div>
        <div className="facts">
          <span><b>Context</b> {c.context_window.value ? `${fmtNum(c.context_window.value)} tokens, ${from[c.context_window.source]}` : "unknown"}</span>
          <span><b>Structured output</b> {c.structured_output.value ? words(c.structured_output.value) : "unknown"}</span>
          <span><b>Streaming API</b> {c.streaming.value === null ? "unknown" : c.streaming.value ? "yes" : "no"}</span>
          <span><b>Key</b> {p.key_env ? <code>{p.key_env}</code> : "none"}</span>
          <span><b>Tasks</b> {p.tasks.length ? p.tasks.map(words).join(", ") : "all"}</span>
        </div>
        {p.missing_env.length > 0 && <p className="small">Set {p.missing_env.map((n) => <code key={n}>{n} </code>)}in the API server's environment, then restart it.</p>}
        {p.via_outbound_proxy && <p className="small muted">Reached through the outbound proxy. Its host must be in APISEC_OUTBOUND_ALLOW_HOSTS.</p>}
        {!result && p.last_check && !p.last_check.ok && <p className="small wrap">Last check {fmtTime(p.last_check.at)}: {p.last_check.error}</p>}
        {!result && p.last_call && p.last_call.status !== "ok" && <p className="small wrap">Last call {fmtTime(p.last_call.at)}: {words(p.last_call.status)}. {p.last_call.error}</p>}
        {result && <div className={`state ${result.ok ? "ok" : "error"}`} role={result.ok ? "status" : "alert"}>{result.text}</div>}
        <ErrorNote error={action.error} />
      </div>
      <div className="actions">
        <button className="btn small" onClick={check} disabled={action.pending}>Check</button>
        <button className="btn small" onClick={test} disabled={action.pending} title="Sends one short fixed prompt. A hosted provider may charge for it.">Test request</button>
        <button className="btn small" onClick={onEdit}>Edit</button>
        <button className="btn small" onClick={toggle} disabled={action.pending || busy}>{p.enabled ? "Disable" : "Enable"}</button>
        <Confirm label="Delete" question={`Delete ${p.key}?`} disabled={action.pending} onConfirm={() => action.run(async () => { await api.deleteProvider(p.key); await onChanged(); })} />
      </div>
    </article>
  );
}

const cost = (n: number) => `$${n < 1 ? n.toFixed(4) : n.toFixed(2)}`;

function UsageView() {
  const usage = useLoad(() => api.aiUsage(), []);
  return (
    <Async state={usage}>
      {(u) => {
        const sum = (f: (t: (typeof u.totals)[number]) => number) => u.totals.reduce((a, t) => a + f(t), 0);
        const calls = sum((t) => t.calls), silent = sum((t) => t.calls_without_usage), unknown = sum((t) => t.calls_with_unknown_cost);
        const byProvider: Record<string, number> = {};
        for (const t of u.totals) byProvider[t.provider] = (byProvider[t.provider] ?? 0) + t.input_tokens + t.output_tokens;
        return calls === 0 ? <Card><Empty title="No model has been called yet">Tokens and cost appear here after the first request.</Empty></Card> : (
          <>
            <div className="stats">
              <Stat label="Calls" value={fmtNum(calls)} hint={`${fmtNum(sum((t) => (t.status === "ok" ? 0 : t.calls)))} did not succeed`} />
              <Stat label="Input tokens" value={fmtNum(sum((t) => t.input_tokens))} hint={silent ? `${fmtNum(silent)} calls did not report tokens` : undefined} /><Stat label="Output tokens" value={fmtNum(sum((t) => t.output_tokens))} />
              <Stat label="Known cost" value={unknown === calls ? "unknown" : cost(sum((t) => t.cost_known_part_usd))} hint={unknown ? `${fmtNum(unknown)} calls have no known cost` : "covers every call"} />
            </div>
            <div className="two-col">
              <Card><Columns label="Tokens per day" unit="Tokens" data={u.daily.map((d) => ({ name: d.day, value: d.input_tokens + d.output_tokens, note: `${d.calls} calls, ${d.failed} failed` }))} /></Card>
              <Card title="Tokens by provider"><Bars data={byProvider} /></Card>
            </div>
            <Card title="By provider and task">
              <Table><thead><tr><th>Provider</th><th>Task</th><th>Result</th><th className="nums">Calls</th><th className="nums">Input</th><th className="nums">Output</th><th className="nums">Cost</th></tr></thead>
                <tbody>{u.totals.map((t, i) => (
                  <tr key={i}><td>{t.provider}</td><td>{words(t.task)}</td><td><Pill value={t.status} /></td><td className="nums">{fmtNum(t.calls)}</td>{t.calls_without_usage === t.calls ? <><td className="nums muted">not reported</td><td className="nums muted">not reported</td></> : <><td className="nums">{fmtNum(t.input_tokens)}</td><td className="nums">{fmtNum(t.output_tokens)}</td></>}
                    <td className="nums">{t.cost_usd !== null ? cost(t.cost_usd) : t.cost_known_part_usd > 0 ? `at least ${cost(t.cost_known_part_usd)}` : "unknown"}</td></tr>
                ))}</tbody></Table>
              <p className="muted small">Cost comes from the provider when it reports one, otherwise from the prices you set. Without either it stays unknown.</p>
            </Card>
          </>
        );
      }}
    </Async>
  );
}

const LIMIT = 50;
function History() {
  const [status, setStatus] = useState("");
  const [provider, setProvider] = useState("");
  const [offset, setOffset] = useState(0);
  const providers = useLoad(() => api.aiProviders(), []);
  const runs = useLoad(() => api.aiExecutions({ status, provider, limit: LIMIT, offset }), [status, provider, offset]);
  return (
    <Card title="Model calls">
      <div className="filters">
        <label>Provider<select value={provider} onChange={(e) => { setProvider(e.target.value); setOffset(0); }}><option value="">All</option>{(providers.data ?? []).map((p) => <option key={p.key}>{p.key}</option>)}</select></label>
        <label>Result<select value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}><option value="">All</option>{["ok", "error", "invalid_output"].map((s) => <option key={s} value={s}>{words(s)}</option>)}</select></label>
      </div>
      <Async state={runs}>
        {(r) => r.items.length === 0 ? <Empty title="No calls recorded" /> : (
          <>
            <Calls items={r.items} />
            <Pager total={r.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Async>
      <p className="muted small">Prompts and answers are not kept here, only what was called, how large it was and how it ended. Each fallback attempt is its own row.</p>
    </Card>
  );
}

export function Calls({ items }: { items: Execution[] }) {
  return (
    <Table className="wide"><thead><tr><th>When</th><th>Provider</th><th>Task</th><th>Result</th><th className="nums">Tokens in / out</th><th className="nums">Cost</th><th className="nums">Time</th><th>Started by</th></tr></thead>
      <tbody>{items.map((x) => (
        <tr key={x.id}><td>{fmtTime(x.at)}</td><td>{x.provider}<div className="muted small wrap">{x.model}</div></td><td>{words(x.task)}</td><td><Pill value={x.status} />{x.error && <div className="small detail">{x.error}</div>}</td>
          <td className="nums">{x.usage_status !== "reported" ? "not reported" : `${fmtNum(x.input_tokens)} / ${fmtNum(x.output_tokens)}`}</td><td className="nums">{x.cost_usd === null ? "unknown" : `${cost(x.cost_usd)}${x.cost_status === "estimated" ? " est." : ""}`}</td><td className="nums">{fmtMs(x.duration_ms)}</td><td>{x.actor}</td></tr>
      ))}</tbody></Table>
  );
}
