import { type FormEvent, useEffect, useRef, useState } from "react";
import { Link, useOutletContext, useSearchParams } from "react-router-dom";
import { api, type AnalystMessage, type Conversation, type RecordRef, type Review } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Card, Confirm, Empty, ErrorNote, PageHead, Pill, TabPanel, Tabs, fmtTime, useAction, useLoad, words } from "../ui";

const PROMPTS = [
  "Which endpoints answered without credentials although a specification declares authentication?",
  "Group the endpoints by what they appear to do.",
  "Where is discovery coverage weakest, and why?",
  "Which research entries match the technologies and API types seen here?",
];

export function Analyst() {
  const { project, reloadProject } = useOutletContext<ProjectContext>();
  const status = useLoad(() => api.aiStatus(project.id), [project.id]);
  const [view, setView] = useState<"ask" | "suggestions">("ask");
  const action = useAction();
  const optOut = (value: boolean) => action.run(async () => { await api.setAiOptOut(project.id, value); status.reload(); reloadProject(); });
  return (
    <div className="page">
      <PageHead title="Analyst" lead={`Ask about ${project.name}. Answers use only this project's records and the research library. The analyst can read; it cannot scan, change scope or contact a target.`}>
        {can(project, "admin") && status.data && (status.data.ai_opt_out
          ? <button className="btn" disabled={action.pending} onClick={() => optOut(false)}>Allow AI for this project</button>
          : <Confirm label="Turn off AI for this project" question="No project data will be sent to a model." onConfirm={() => optOut(true)} disabled={action.pending} />)}
      </PageHead>
      <ErrorNote error={action.error} />
      {!can(project, "analyst") ? <Card><Empty title="Analyst role needed">Viewers cannot send project data to a model.</Empty></Card> : (
        <Async state={status}>
          {(s) => (
            <>
              {s.ai_opt_out ? <div className="state warn">AI is turned off for this project. Earlier conversations stay readable.</div>
                : !s.ready && <div className="state warn">No model is set up for this. An administrator can add one under AI models.</div>}
              <Tabs label="Analyst" value={view} onChange={setView} tabs={[{ key: "ask", label: "Conversations" }, { key: "suggestions", label: "Suggestions" }]} />
              {/* Hidden, not removed: a draft or a running question must survive a look at the other tab. */}
              <TabPanel of="ask" hidden={view !== "ask"}><Workspace project={project.id} enabled={s.ready && !s.ai_opt_out} /></TabPanel>
              {view === "suggestions" && <TabPanel of="suggestions"><Suggestions project={project.id} enabled={!s.ai_opt_out && Boolean(s.tasks.endpoint_analysis)} /></TabPanel>}
            </>
          )}
        </Async>
      )}
    </div>
  );
}

function Workspace({ project, enabled }: { project: string; enabled: boolean }) {
  const threads = useLoad(() => api.conversations(project), [project]);
  const [current, setCurrent] = useState<Conversation | null>(null);
  const [question, setQuestion] = useState("");
  const [asked, setAsked] = useState("");
  const action = useAction();
  const [spoken, setSpoken] = useState("");
  const [params, setParams] = useSearchParams();
  const wanted = params.get("c"); // in the URL, so going back from a cited record returns to the same conversation
  const show = (c: Conversation | null) => { setCurrent(c); setParams(c ? { c: c.id } : {}, { replace: true }); };
  const { run } = action;
  useEffect(() => {
    if (!wanted) setCurrent(null);
    else if (wanted !== current?.id && !action.pending) void run(async () => setCurrent(await api.conversation(project, wanted)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wanted]);
  const end = useRef<HTMLDivElement>(null);
  const count = current?.messages.length ?? 0;
  useEffect(() => { if (count || asked) end.current?.scrollIntoView?.({ block: "nearest" }); }, [count, asked]);

  const send = async (text: string, fromBox = false) => {
    if (!text.trim() || action.pending) return;
    setAsked(text); setSpoken("Reading the project's records.");
    if (fromBox) setQuestion("");
    const ok = await action.run(async () => {
      const c = await api.ask(project, text, current?.id ?? null);
      const last = c.messages[c.messages.length - 1];
      show(c);
      setSpoken(last.status === "ok" ? last.content : "No model could answer.");
    });
    if (!ok) { setSpoken(""); if (fromBox) setQuestion((typed) => typed || text); }
    setAsked("");
    threads.reload();
  };
  const submit = (e: FormEvent) => { e.preventDefault(); void send(question, true); };
  return (
    <div className="analyst">
      <aside className="threads" aria-label="Conversations">
        <button className="btn small" disabled={action.pending} onClick={() => show(null)}>New conversation</button>
        {(threads.data ?? []).map((t) => <button key={t.id} type="button" className="thread" title={t.title} aria-current={t.id === current?.id} disabled={action.pending} onClick={() => action.run(async () => show(await api.conversation(project, t.id)))}>{t.title}</button>)}
        {threads.error && <ErrorNote error={threads.error} />}
      </aside>
      <div className="conversation">
        {!current && !asked && (
          <div className="page-panel">
            <h2>What do you want to know?</h2>
            <div className="prompts">{PROMPTS.map((p) => <button key={p} className="btn" disabled={!enabled || action.pending} onClick={() => send(p)}>{p}</button>)}</div>
          </div>
        )}
        {current?.messages.map((m, i) => m.role === "user" ? <div key={m.id} className="turn user">{m.content}</div> : <Answer key={m.id} m={m} project={project} retry={m.status !== "ok" && i === count - 1 && enabled && !action.pending ? () => send(current.messages[i - 1]?.content ?? "") : undefined} />)}
        {asked && <><div className="turn user">{asked}</div><div className="turn assistant"><span className="muted">Reading the project's records…</span><div className="loading"><i /><i /></div></div></>}
        <div className="sr" aria-live="polite">{spoken}</div>
        <ErrorNote error={action.error} />
        <div ref={end} />
        <form className="composer" onSubmit={submit}>
          <textarea rows={2} maxLength={2000} aria-label="Question" placeholder="Ask about endpoints, coverage, authentication, research or scans" value={question} disabled={!enabled}
            onChange={(e) => setQuestion(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); void send(question, true); } }} />
          <button className="btn primary" disabled={!enabled || action.pending || !question.trim()}>Ask</button>
        </form>
        <div className="actions small muted">
          <span>Only you can see your conversations. Recognised secrets are removed before anything is sent.</span>
          {current && <Confirm label="Delete conversation" question="Delete it for good?" disabled={action.pending} onConfirm={() => action.run(async () => { await api.deleteConversation(project, current.id); show(null); threads.reload(); })} />}
        </div>
      </div>
    </div>
  );
}

function Ref({ r, project }: { r: RecordRef; project: string }) {
  const to = r.type === "endpoint" ? `/p/${project}/endpoints/${r.id}` : r.type === "scan" ? `/p/${project}/scans/${r.id}` : r.type === "research" ? `/research/${encodeURIComponent(r.id)}` : r.type === "owasp" ? `/p/${project}/coverage` : `/p/${project}`;
  return <Link className="ref" to={to}>{r.label}</Link>;
}

function Answer({ m, project, retry }: { m: AnalystMessage; project: string; retry?: () => void }) {
  const refs = (list: string[]) => list.map((id) => (m.records[id] ? <Ref key={id} r={m.records[id]} project={project} /> : <span key={id} className="ref">{id}</span>));
  const failed = m.attempts.filter((a) => a.status !== "ok");
  return (
    <article className="turn assistant" aria-label="Answer">
      {m.status !== "ok" ? <div className="state error"><strong>No answer.</strong> {m.content}{failed.length > 0 && <ul>{failed.map((a, i) => <li key={i}>{a.provider}: {words(a.status)}. {a.error}</li>)}</ul>}{retry && <button className="btn small" onClick={retry}>Ask again</button>}</div> : <div className="answer">{m.content}</div>}
      {m.facts.length > 0 && <div className="claims"><h3>From the records</h3><ul>{m.facts.map((f, i) => <li key={i}>{f.statement}<div>{refs(f.refs)}</div></li>)}</ul></div>}
      {m.hypotheses.length > 0 && <div className="claims guess"><h3>Unconfirmed</h3><ul>{m.hypotheses.map((h, i) => <li key={i}>{h.statement}{h.verify && <div className="muted small">To check: {h.verify}</div>}<div>{refs(h.refs)}</div></li>)}</ul></div>}
      {m.gaps.length > 0 && <div><h3>Not in the records</h3><ul className="plain">{m.gaps.map((g, i) => <li key={i}>{g}</li>)}</ul></div>}
      <details className="small"><summary>{m.model ? `Answered by ${m.model} (${m.provider})` : "No model answered"}, {fmtTime(m.created_at)}</summary>
        <dl className="kv">
          <dt>Records sent</dt><dd>{Object.entries(m.sent).filter(([k]) => k !== "endpoints_total").map(([k, v]) => `${k}: ${v}${k === "endpoint" && m.sent.endpoints_total ? ` of ${m.sent.endpoints_total}` : ""}`).join(", ") || "none"}</dd>
          <dt>Recognised secrets removed</dt><dd>{m.redactions}</dd>
          {m.status === "ok" && failed.length > 0 && <><dt>Tried first</dt><dd>{failed.map((a, i) => <div key={i}>{a.provider}: {words(a.status)}. {a.error}</div>)}</dd></>}
        </dl>
        <p className="muted">Every cited record exists in this project or in the research library shared by this installation. The wording is not checked against them; that is for you to judge.</p>
      </details>
    </article>
  );
}

function Suggestions({ project, enabled }: { project: string; enabled: boolean }) {
  const reviews = useLoad(() => api.reviews(project), [project]);
  const action = useAction();
  const [note, setNote] = useState("");
  const run = () => action.run(async () => {
    const r = await api.analyzeEndpoints(project);
    setNote(r.review ? `${r.model} made a suggestion. Review it below.` : `No suggestion was produced. ${r.attempts.map((a) => `${a.provider}: ${a.error || a.status}`).join(" ")}`);
    reviews.reload();
  });
  return (
    <Card title="Suggestions" actions={<button className="btn small" disabled={!enabled || action.pending} onClick={run}>{action.pending ? "Working…" : "Analyse endpoints"}</button>}>
      <p className="muted">A suggestion changes nothing by itself. Accepting one records that a person agreed with it.</p>
      <ErrorNote error={action.error} />
      {note && <div className="state" role="status">{note}</div>}
      <Async state={reviews}>
        {(r) => <Reviews items={r.items} project={project} busy={action.pending} onDecide={(id, accept) => action.run(async () => { await api.decideReview(project, id, accept); reviews.reload(); })} />}
      </Async>
    </Card>
  );
}

export function Reviews({ items, project, busy, onDecide }: { items: Review[]; project?: string; busy: boolean; onDecide?: (id: string, accept: boolean) => void }) {
  if (items.length === 0) return <Empty title="No suggestions yet" />;
  return (
    <div className="list">
      {items.map((r) => (
        <article key={r.id} className="review" aria-label={`Suggestion from ${r.model}`}>
          <div className="page-head">
            <div><strong>{words(r.task)}</strong> {r.subject?.key && <>for <Link to={`/research/${r.subject.id}`}>{r.subject.key}</Link></>} <Pill value={r.status} /><div className="muted small">{r.model} ({r.provider}), {fmtTime(r.created_at)}{r.reviewed_by && `, decided by ${r.reviewed_by}`}</div></div>
            {onDecide && r.status === "suggestion" && <div className="actions"><button className="btn small" disabled={busy} onClick={() => onDecide(r.id, true)}>Accept</button><button className="btn small" disabled={busy} onClick={() => onDecide(r.id, false)}>Reject</button></div>}
          </div>
          {r.result ? <Result value={r.result} endpoints={r.endpoints} project={project} /> : <p className="muted">No content.</p>}
        </article>
      ))}
    </div>
  );
}

/** Model output is untrusted: rendered as text only, whatever its shape. */
function Result({ value, name, endpoints, project }: { value: unknown; name?: string; endpoints?: Record<string, string>; project?: string }) {
  const pass = { endpoints, project };
  if (value === null || value === undefined || value === "" || (Array.isArray(value) && value.length === 0)) return <span className="muted">none</span>;
  if (Array.isArray(value) && name === "endpoint_ids") return <div>{value.map((id: string) => (endpoints?.[id] ? <Link key={id} className="ref" to={`/p/${project}/endpoints/${id}`}>{endpoints[id]}</Link> : <span key={id} className="ref">no longer in the inventory</span>))}</div>;
  if (Array.isArray(value)) return value.every((v) => typeof v !== "object") ? <>{value.join(", ")}</> : <ul className="items">{value.map((v, i) => <li key={i}><Item value={v} {...pass} /></li>)}</ul>;
  if (typeof value === "object") return <dl className="kv">{Object.entries(value).map(([k, v]) => <div key={k} className="pair"><dt>{k === "endpoint_ids" ? "endpoints" : words(k)}</dt><dd><Result value={v} name={k} {...pass} /></dd></div>)}</dl>;
  if (typeof value === "boolean") return <>{value ? "yes" : "no"}</>;
  return <>{String(value)}</>;
}

/** One of several objects: its own name is the heading, so a list of groups reads as a list and not as a dump of fields. */
function Item({ value, ...pass }: { value: unknown; endpoints?: Record<string, string>; project?: string }) {
  const { name, description, endpoint_ids: ids, ...rest } = (typeof value === "object" && value ? value : {}) as Record<string, unknown>;
  if (typeof name !== "string" || !name || (description && typeof description !== "string")) return <Result value={value} {...pass} />;
  return (
    <>
      <strong>{name}</strong>
      {description ? <p className="muted small">{String(description)}</p> : null}
      {ids !== undefined && <Result value={ids} name="endpoint_ids" {...pass} />}
      {Object.keys(rest).length > 0 && <Result value={rest} {...pass} />}
    </>
  );
}
