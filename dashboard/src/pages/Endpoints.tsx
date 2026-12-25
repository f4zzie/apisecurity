import { useEffect, useRef, useState } from "react";
import { Link, useOutletContext, useSearchParams } from "react-router-dom";
import { api } from "../api";
import type { ProjectContext } from "../App";
import { AUTH_LABEL, Async, Auth, Card, Empty, Method, PageHead, Pager, Path, Pill, Table, useLoad, words } from "../ui";

const LIMIT = 50;
const FILTERS = [
  ["method", "Method"], ["host", "Host"], ["api_type", "API type"], ["auth", "Authentication"], ["validation", "Validation"], ["classification", "Origin"], ["source", "Source"],
] as const;

/** Filters live in the URL, so a filtered inventory can be linked to and survives the back button. */
export function Endpoints() {
  const { project } = useOutletContext<ProjectContext>();
  const [params, setParams] = useSearchParams();
  const query = params.get("search") ?? "";
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const [search, setSearch] = useState(query);
  const update = (changes: Record<string, string>) => setParams((old) => {
    const next = new URLSearchParams(old);
    next.delete("offset");
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    return next;
  }, { replace: true });
  // The timer must use the filters as they are when it fires, not as they were when typing began.
  const current = useRef(update);
  current.current = update;
  const sent = useRef(query);
  useEffect(() => {
    if (search === sent.current) return;
    const t = setTimeout(() => { sent.current = search; current.current({ search }); }, 300);
    return () => clearTimeout(t);
  }, [search]);
  useEffect(() => { if (query !== sent.current) { sent.current = query; setSearch(query); } }, [query]); // changed by a link or the back button
  const filters = Object.fromEntries(FILTERS.map(([k]) => [k, params.get(k) ?? ""]));
  const facets = useLoad(() => api.facets(project.id), [project.id]);
  const page = useLoad(() => api.endpoints(project.id, { ...filters, search: query, limit: LIMIT, offset }), [project.id, params.toString()]);
  const active = Object.values(filters).some(Boolean) || query;
  return (
    <div className="page">
      <PageHead title="Endpoints" lead="Every endpoint any source reported. Only “live” and “auth required” were confirmed against the target; the rest may not exist." />
      <Card>
        <div className="filters even">
          <label className="grow">Search<input type="search" placeholder="URL contains…" value={search} onChange={(e) => setSearch(e.target.value)} /></label>
          {FILTERS.map(([key, label]) => (
            <label key={key}>{label}
              <select value={filters[key]} onChange={(e) => update({ [key]: e.target.value })}>
                <option value="">All</option>
                {/* a value from a link stays selectable even if nothing has it now */}
                {filters[key] && !(filters[key] in (facets.data?.[key] ?? {})) && <option value={filters[key]}>{words(filters[key])}</option>}
                {Object.entries(facets.data?.[key] ?? {}).map(([name, n]) => <option key={name} value={name}>{(key === "auth" && AUTH_LABEL[name as keyof typeof AUTH_LABEL]) || words(name)} ({n})</option>)}
              </select>
            </label>
          ))}
          {active && <button className="btn" onClick={() => { sent.current = ""; setSearch(""); setParams({}, { replace: true }); }}>Clear</button>}
        </div>
        <Async state={page}>
          {(p) => p.items.length === 0 ? (
            <Empty title={active ? "No endpoints match these filters" : "No endpoints discovered yet"}>{!active && "Run a scan or import a specification."}</Empty>
          ) : (
            <>
              <Table className="wide"><thead><tr><th>Endpoint</th><th>Validation</th><th>Authentication</th><th>Origin</th><th className="nums">Confidence</th><th>Sources</th></tr></thead>
                <tbody>{p.items.map((e) => (
                  <tr key={e.id}>
                    <td><span className="ep"><Method value={e.method} />{e.method_assumed && <span className="muted" title="Method was not stated by the source; GET assumed">?</span>}<span><Link to={e.id}><Path value={e.host + e.path_template} /></Link>{e.deprecated && <> <Pill value="deprecated" tone="warn" /></>}</span></span></td>
                    <td><Pill value={e.validation_state} /></td><td><Auth value={e.auth_class} /></td><td className="keep">{words(e.source_classification)}</td>
                    <td className="nums">{e.confidence.toFixed(2)}</td><td className="wrap muted small">{e.sources.join(", ")}</td>
                  </tr>
                ))}</tbody></Table>
              <Pager total={p.total} limit={LIMIT} offset={p.offset} onChange={(o) => update({ offset: o ? String(o) : "" })} />
            </>
          )}
        </Async>
      </Card>
    </div>
  );
}
