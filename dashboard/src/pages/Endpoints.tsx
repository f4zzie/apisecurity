import { useEffect, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { api } from "../api";
import type { ProjectContext } from "../App";
import { Async, Card, Empty, Pager, Pill, useLoad } from "../ui";

const LIMIT = 50;

export function Endpoints() {
  const { project } = useOutletContext<ProjectContext>();
  const [filters, setFilters] = useState({ classification: "", validation: "", source: "", method: "" });
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  useEffect(() => { const t = setTimeout(() => { setQuery(search); setOffset(0); }, 300); return () => clearTimeout(t); }, [search]);
  const facets = useLoad(() => api.facets(project.id), [project.id]);
  const page = useLoad(() => api.endpoints(project.id, { ...filters, search: query, limit: LIMIT, offset }), [project.id, filters, query, offset]);
  const set = (k: keyof typeof filters, v: string) => { setFilters({ ...filters, [k]: v }); setOffset(0); };
  const active = Object.values(filters).some(Boolean) || query;
  const select = (k: keyof typeof filters, label: string, facet: string) => (
    <label>{label}
      <select value={filters[k]} onChange={(e) => set(k, e.target.value)}>
        <option value="">All</option>
        {Object.entries(facets.data?.[facet] ?? {}).map(([name, n]) => <option key={name} value={name}>{name.replace(/_/g, " ")} ({n})</option>)}
      </select>
    </label>
  );
  return (
    <div className="page">
      <Card title="Endpoint inventory">
        <div className="filters">
          <label className="grow">Search<input type="search" placeholder="URL contains…" value={search} onChange={(e) => setSearch(e.target.value)} /></label>
          {select("validation", "Validation", "validation")}
          {select("classification", "Origin", "classification")}
          {select("source", "Source", "source")}
          {select("method", "Method", "method")}
          {active && <button className="btn small" onClick={() => { setFilters({ classification: "", validation: "", source: "", method: "" }); setSearch(""); }}>Clear</button>}
        </div>
        <p className="muted small">“Origin” is how an endpoint became known. Only endpoints with validation “live” or “auth required” were confirmed against the target; the rest may not exist.</p>
        <Async state={page}>
          {(p) => p.items.length === 0 ? (
            <Empty title={active ? "No endpoints match these filters" : "No endpoints discovered yet"}>{!active && "Run a scan or import a specification."}</Empty>
          ) : (
            <>
              <table><thead><tr><th>Method</th><th>Endpoint</th><th>Origin</th><th>Validation</th><th>Confidence</th><th>Sources</th></tr></thead>
                <tbody>{p.items.map((e) => (
                  <tr key={e.id}>
                    <td><code>{e.method}</code>{e.method_assumed && <span className="muted" title="Method was not stated by the source; GET assumed"> ?</span>}</td>
                    <td className="wrap"><Link to={e.id}>{e.host}{e.path_template}</Link>{e.deprecated && <> <Pill value="deprecated" tone="warn" /></>}</td>
                    <td><Pill value={e.source_classification} tone="" /></td><td><Pill value={e.validation_state} /></td>
                    <td>{e.confidence.toFixed(2)}</td><td className="wrap">{e.sources.join(", ")}</td>
                  </tr>
                ))}</tbody></table>
              <Pager total={p.total} limit={LIMIT} offset={p.offset} onChange={setOffset} />
            </>
          )}
        </Async>
      </Card>
    </div>
  );
}
