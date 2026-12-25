import { type FormEvent, useState } from "react";
import { Link, useOutletContext, useSearchParams } from "react-router-dom";
import { api, type Knowledge, type ResearchSource, type SemanticStatus } from "../api";
import type { ShellContext } from "../App";
import { Async, Bars, Card, Empty, ErrorNote, PageHead, Pager, Pill, Stat, TabPanel, Table, Tabs, fmtDay, fmtNum, fmtTime, useAction, useLoad } from "../ui";
import { Reviews } from "./Analyst";

type View = "library" | "sources" | "suggestions";
const LIMIT = 25;
const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];

export function Research() {
  const { meta } = useOutletContext<ShellContext>();
  const [params, setParams] = useSearchParams();
  const admin = meta.user.is_superuser;
  const wanted = params.get("view");
  const view: View = wanted === "sources" || (wanted === "suggestions" && admin) ? wanted : "library";
  return (
    <div className="page">
      <PageHead title="Research" lead="Published advisories and reports, kept with their source. Reference material only: an entry here says nothing about whether your targets are affected." />
      <Tabs label="Research" value={view} onChange={(v) => setParams({ view: v }, { replace: true })}
        tabs={[{ key: "library", label: "Library" }, { key: "sources", label: "Sources and imports" }, ...(admin ? [{ key: "suggestions" as const, label: "Suggestions" }] : [])]} />
      <TabPanel of={view}>
        {view === "library" ? <Library admin={admin} /> : view === "sources" ? <Sources admin={admin} /> : <Suggestions />}
      </TabPanel>
    </div>
  );
}

const withheldNote = (s: SemanticStatus) => (s.withheld > 0 ? ` ${fmtNum(s.withheld)} imported ${s.withheld === 1 ? "entry is" : "entries are"} private, not sent to this remote provider and not found this way.` : "");

/** A text field that follows its own applied value, and is left alone when any other filter changes. */
function useDraft(applied: string) {
  const [state, setState] = useState({ applied, draft: applied });
  if (state.applied !== applied) setState({ applied, draft: applied });
  return [state.applied === applied ? state.draft : applied, (draft: string) => setState({ applied, draft })] as const;
}

function Library({ admin }: { admin: boolean }) {
  const [params, setParams] = useSearchParams();
  const filter = (k: string) => params.get(k) ?? "";
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const [text, setText] = useDraft(filter("q"));
  const [cwe, setCwe] = useDraft(filter("cwe"));
  const [technology, setTechnology] = useDraft(filter("technology"));
  const [byMeaning, setByMeaning] = useState(false);
  const [similar, setSimilar] = useState<Knowledge[] | null>(null);
  const action = useAction();
  const overview = useLoad(() => api.researchOverview(), []);
  const page = useLoad(() => api.knowledge({ q: filter("q"), cwe: filter("cwe"), owasp: filter("owasp"), severity: filter("severity"), technology: filter("technology"), limit: LIMIT, offset }), [params.toString()]);
  const update = (changes: Record<string, string>) => setParams((old) => {
    const next = new URLSearchParams(old);
    next.delete("offset");
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    return next;
  }, { replace: true });
  const search = (e: FormEvent) => {
    e.preventDefault();
    if (byMeaning && text.trim()) void action.run(async () => setSimilar((await api.semanticSearch(text.trim())).items));
    else { setSimilar(null); update({ q: text.trim(), cwe: cwe.trim(), technology: technology.trim() }); }
  };
  const active = ["q", "cwe", "owasp", "severity", "technology"].some(filter);
  const semantic = overview.data?.semantic;
  return (
    <>
      <Async state={overview}>
        {(o) => o.total === 0 ? null : (
          <div className="stats">
            <Stat label="Entries" value={fmtNum(o.total)} />
            {SEVERITIES.filter((s) => o.severity[s]).map((s) => <Stat key={s} label={`Published as ${s}`} value={fmtNum(o.severity[s])} />)}
          </div>
        )}
      </Async>
      <Card>
        <form className="filters" onSubmit={search}>
          <label className="grow">Search<input type="search" placeholder="CVE, GHSA, package or words" value={text} onChange={(e) => setText(e.target.value)} /></label>
          {!byMeaning && (
            <>
              <label>Severity<select value={filter("severity")} onChange={(e) => update({ severity: e.target.value })}><option value="">All</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></label>
              <label>OWASP category<select value={filter("owasp")} onChange={(e) => update({ owasp: e.target.value })}><option value="">All</option>{(overview.data?.owasp ?? []).map((o) => <option key={o.category} value={o.category}>{o.category.split(":")[0]} {o.title} ({o.count})</option>)}</select></label>
              <label>CWE<input placeholder="CWE-639" value={cwe} onChange={(e) => setCwe(e.target.value)} /></label>
              <label>Technology<input placeholder="npm:express" value={technology} onChange={(e) => setTechnology(e.target.value)} /></label>
            </>
          )}
          {semantic?.ready && <label className="check"><input type="checkbox" checked={byMeaning} onChange={(e) => { setByMeaning(e.target.checked); setSimilar(null); }} /> Search by meaning</label>}
          <button className="btn primary" disabled={action.pending}>Search</button>
          {(active || similar) && <button type="button" className="btn" onClick={() => { setText(""); setCwe(""); setTechnology(""); setSimilar(null); setParams({}, { replace: true }); }}>Clear</button>}
        </form>
        {byMeaning && semantic && <p className="muted small">Your words are sent to {semantic.provider} ({semantic.model}). {fmtNum(semantic.indexed)} of {fmtNum(semantic.entries)} entries are indexed.{withheldNote(semantic)}</p>}
        <ErrorNote error={action.error} />
        {similar ? (similar.length === 0 ? <Empty title="Nothing similar found" /> : <Entries items={similar} />) : (
          <Async state={page}>
            {(p) => p.items.length === 0
              ? <Empty title={active ? "No entries match" : "The library is empty"}>{!active && (admin ? <Link to="/research?view=sources">Fetch advisories or import an export</Link> : "An administrator can fetch advisories or import an export.")}</Empty>
              : <><Entries items={p.items} /><Pager total={p.total} limit={LIMIT} offset={offset} onChange={(o) => update({ offset: o ? String(o) : "" })} /></>}
          </Async>
        )}
      </Card>
      {overview.data && overview.data.total > 0 && (
        <div className="two-col">
          <Card title="Entries by OWASP category"><Bars data={Object.fromEntries(overview.data.owasp.filter((o) => o.count).map((o) => [`${o.category.split(":")[0]} ${o.title}`, o.count]))} /></Card>
          <Card title="Most common weaknesses"><div className="chips">{Object.entries(overview.data.cwe).map(([c, n]) => <button key={c} className="btn small" onClick={() => { setSimilar(null); setByMeaning(false); update({ cwe: c }); }}>{c} <span className="muted">{n}</span></button>)}</div></Card>
        </div>
      )}
    </>
  );
}

function Entries({ items }: { items: Knowledge[] }) {
  return (
    <Table><thead><tr><th>Entry</th><th>Identifiers</th><th>Severity</th><th>Weakness</th><th>Published</th></tr></thead>
      <tbody>{items.map((k) => (
        <tr key={k.id}>
          <td><Link to={`/research/${k.id}`}>{k.title}</Link><div className="muted small wrap">{k.technologies.slice(0, 3).join(", ")}{k.score !== undefined && ` similarity ${k.score.toFixed(2)}`}</div></td>
          <td className="small">{[...k.cve_ids, ...k.ghsa_ids].slice(0, 3).map((i) => <div key={i} className="keep"><code>{i}</code></div>)}</td>
          <td>{k.severity || "unknown"}</td><td className="small">{k.cwe_ids.slice(0, 3).join(", ") || "—"}</td><td>{fmtDay(k.published_at)}</td>
        </tr>
      ))}</tbody></Table>
  );
}

function Sources({ admin }: { admin: boolean }) {
  const sources = useLoad(() => api.researchSources(), []);
  const runs = useLoad(() => api.syncRuns(), []);
  const overview = useLoad(() => api.researchOverview(), []);
  const index = useAction();
  const [note, setNote] = useState("");
  const reload = () => { sources.reload(); runs.reload(); overview.reload(); };
  const semantic = overview.data?.semantic;
  return (
    <>
      <Async state={sources}>
        {(s) => (
          <>
            {s.sources.map((x) => <Source key={x.key} source={x} admin={admin} onChanged={reload} />)}
            <Card title="Not available"><dl className="kv">{Object.entries(s.not_implemented).map(([k, v]) => <div key={k} className="pair"><dt>{k}</dt><dd>{v}</dd></div>)}</dl></Card>
          </>
        )}
      </Async>
      <Card title="Search by meaning">
        {!semantic ? <Async state={overview}>{() => null}</Async> : semantic.available ? (
          <>
            <p>{fmtNum(semantic.indexed)} of {fmtNum(semantic.entries)} entries indexed with {semantic.model} ({semantic.provider}), compared {semantic.engine === "pgvector" ? "in PostgreSQL with pgvector" : "in the API process"}.{withheldNote(semantic)}</p>
            {admin && semantic.indexed < semantic.entries && <button className="btn" disabled={index.pending} onClick={() => index.run(async () => { const r = await api.semanticIndex(); setNote(`${fmtNum(r.embedded)} entries indexed, ${fmtNum(r.remaining)} left.`); overview.reload(); })}>{index.pending ? "Indexing…" : "Index entries"}</button>}
          </>
        ) : <p className="muted">Off. {semantic.reason} Word search works without it.</p>}
        {note && <div className="state" role="status">{note}</div>}
        <ErrorNote error={index.error} />
      </Card>
      <Card title="Sync history">
        <Async state={runs}>
          {(r) => r.length === 0 ? <Empty title="Nothing has been fetched yet" /> : (
            <Table><thead><tr><th>Started</th><th>Source</th><th>Result</th><th className="nums">Fetched</th><th className="nums">New</th><th className="nums">Updated</th><th className="nums">Merged</th></tr></thead>
              <tbody>{r.map((x, i) => <tr key={i}><td>{fmtTime(x.started_at)}</td><td>{x.source}</td><td><Pill value={x.status} />{x.error && <div className="small wrap">{x.error}</div>}</td><td className="nums">{x.fetched}</td><td className="nums">{x.created}</td><td className="nums">{x.updated}</td><td className="nums">{x.deduplicated}</td></tr>)}</tbody></Table>
          )}
        </Async>
      </Card>
    </>
  );
}

function Source({ source, admin, onChanged }: { source: ResearchSource; admin: boolean; onChanged: () => void }) {
  const action = useAction();
  const [note, setNote] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [attribution, setAttribution] = useState("");
  const [allowed, setAllowed] = useState(false);
  const [round, setRound] = useState(0);
  const [filters, setFilters] = useState({ ecosystem: String(source.config.ecosystem ?? ""), severity: String(source.config.severity ?? ""), cwes: String(source.config.cwes ?? ""), token_env: String(source.config.token_env ?? "") });
  const say = (r: { fetched: number; created: number; updated: number; error: string }) => { setNote(r.error || `${r.fetched} read, ${r.created} new, ${r.updated} updated.`); onChanged(); };
  const local = source.key === "local-export";
  const sync = () => action.run(async () => say(await api.syncSource(source.key, 100)));
  const toggle = () => action.run(async () => { await api.configureSource(source.key, { enabled: !source.enabled }); onChanged(); });
  const save = (e: FormEvent) => { e.preventDefault(); void action.run(async () => {
    const config = Object.fromEntries(Object.entries({ ...source.config, ...filters }).filter(([, v]) => v !== ""));
    await api.configureSource(source.key, { config }); setNote("Saved."); onChanged();
  }); };
  const upload = (e: FormEvent) => { e.preventDefault(); setNote(""); if (file) void action.run(async () => { say(await api.importResearch(file, attribution)); setFile(null); setAttribution(""); setAllowed(false); setRound(round + 1); }); };
  return (
    <Card title={source.name} actions={admin && !local ? <>
      <button className="btn small primary" disabled={action.pending || !source.enabled} onClick={sync}>{action.pending ? "Working…" : "Fetch latest"}</button>
      <button className="btn small" disabled={action.pending} onClick={toggle}>{source.enabled ? "Disable" : "Enable"}</button></> : undefined}>
      <p className="muted">{source.terms_note} {source.license && `Licence: ${source.license}.`}</p>
      <p className="small">{source.last_sync_at ? `Last updated ${fmtTime(source.last_sync_at)}.` : "Not used yet."}</p>
      {admin && !local && (
        <details className="more"><summary>What to fetch</summary>
          <form className="form" onSubmit={save}>
            <label>Ecosystem<input placeholder="npm, pip, maven…" value={filters.ecosystem} onChange={(e) => setFilters({ ...filters, ecosystem: e.target.value })} /></label>
            <label>Severity<select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}><option value="">Any</option>{SEVERITIES.slice(0, 4).map((s) => <option key={s}>{s}</option>)}</select></label>
            <label>CWE numbers<input placeholder="639,862" value={filters.cwes} onChange={(e) => setFilters({ ...filters, cwes: e.target.value })} /></label>
            <label>Token variable<input placeholder="GITHUB_TOKEN" value={filters.token_env} onChange={(e) => setFilters({ ...filters, token_env: e.target.value })} /><small>optional name of an environment variable; raises the rate limit</small></label>
            <div><button className="btn" disabled={action.pending}>Save</button></div>
          </form>
        </details>
      )}
      {admin && local && (
        <form className="form" onSubmit={upload}>
          <label>JSON export<input key={round} type="file" accept=".json,application/json" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setAllowed(false); }} /><small>Parsed as data, never run. Report bodies and code are not kept, and recognised secrets are removed.</small></label>
          <label>Attribution<input required maxLength={500} placeholder="Where this came from" value={attribution} onChange={(e) => setAttribution(e.target.value)} /></label>
          <label className="check wide"><input type="checkbox" required checked={allowed} onChange={(e) => setAllowed(e.target.checked)} /> I am allowed to store and use this material here.</label>
          <div><button className="btn primary" disabled={action.pending || !file || !allowed}>{action.pending ? "Importing…" : "Import"}</button></div>
        </form>
      )}
      {note && <div className="state" role="status">{note}</div>}
      <ErrorNote error={action.error} />
    </Card>
  );
}

function Suggestions() {
  const reviews = useLoad(() => api.researchReviews(), []);
  const action = useAction();
  return (
    <Card title="Model suggestions">
      <p className="muted">What a model extracted from advisory text. Accepting fills the entry's empty fields with this text, marked as written by the model. Published text is never replaced.</p>
      <ErrorNote error={action.error} />
      <Async state={reviews}>{(r) => <Reviews items={r} busy={action.pending} onDecide={(id, accept) => action.run(async () => { await api.decideResearchReview(id, accept); reviews.reload(); })} />}</Async>
    </Card>
  );
}
