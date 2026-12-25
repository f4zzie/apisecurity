import { Link, useOutletContext } from "react-router-dom";
import { api } from "../api";
import type { ProjectContext } from "../App";
import { AUTH_LABEL, Async, Auth, Card, Empty, EndpointLink, PageHead, Pill, Table, useLoad } from "../ui";

export function Coverage() {
  const { project } = useOutletContext<ProjectContext>();
  const owasp = useLoad(() => api.owasp(project.id), [project.id]);
  const auth = useLoad(() => api.authInsight(project.id), [project.id]);
  const base = `/p/${project.id}`;
  return (
    <div className="page">
      <PageHead title="Coverage map" lead="Where the OWASP API Security Top 10 (2023) would apply to this inventory, and what is known about authentication." />
      <Card title="OWASP API Top 10">
        <Async state={owasp}>
          {(o) => (
            <>
              <p className="muted">{o.note}</p>
              <Table><thead><tr><th>Category</th><th>Counted when</th><th className="nums">Endpoints</th><th className="nums">Research</th><th>Tested</th></tr></thead>
                <tbody>{o.categories.map((c) => (
                  <tr key={c.category}>
                    <td><strong>{c.category.split(":")[0]}</strong> {c.title}
                      {c.sample.length > 0 && <details><summary className="small">Show endpoints</summary><div className="map-eps">{c.sample.map((e) => <EndpointLink key={e.id} base={base} e={e} />)}{(c.endpoints ?? 0) > c.sample.length && <span className="muted small">First {c.sample.length} shown.</span>}</div></details>}</td>
                    <td className="muted small">{c.basis || `Unknown: ${c.why_unknown}`}</td>
                    <td className="nums">{c.endpoints ?? "unknown"}</td>
                    <td className="nums">{c.research_entries ? <Link to={`/research?owasp=${encodeURIComponent(c.category)}`}>{c.research_entries}</Link> : 0}</td>
                    <td><Pill value={c.tested ? "tested" : "not tested"} tone="muted" /></td>
                  </tr>
                ))}</tbody></Table>
            </>
          )}
        </Async>
      </Card>
      <Async state={auth}>
        {(a) => (
          <>
            <Card title="Authentication evidence">
              <Table><thead><tr><th>Class</th><th>What it means</th><th className="nums">Endpoints</th></tr></thead>
                <tbody>{a.classes.map((c) => <tr key={c.key}><td><Auth value={c.key} /></td><td className="muted">{c.description}</td><td className="nums">{c.count ? <Link to={`${base}/endpoints?auth=${c.key}`}>{c.count}</Link> : 0}</td></tr>)}</tbody></Table>
              {Object.keys(a.schemes).length > 0 && <p className="muted small">Schemes named by specifications and captures: {Object.entries(a.schemes).map(([k, v]) => `${k} (${v})`).join(", ")}.</p>}
            </Card>
            <Card title="Declared, but answered without credentials">
              {a.review.length === 0 ? <Empty title="No endpoint contradicts its declaration" /> : (
                <>
                  <p className="muted">The declaration and the response disagree. The specification may be out of date, or the response may be public on purpose. Someone has to check.</p>
                  <div className="map-eps">{a.review.map((e) => <EndpointLink key={e.id} base={base} e={e} />)}</div>
                </>
              )}
            </Card>
            {a.hosts.length > 1 && (
              <Card title="By host">
                <Table><thead><tr><th>Host</th>{a.classes.map((c) => <th key={c.key} className="nums wrap">{AUTH_LABEL[c.key]}</th>)}</tr></thead>
                  <tbody>{a.hosts.map((h) => <tr key={h.host}><td className="wrap">{h.host}</td>{a.classes.map((c) => <td key={c.key} className="nums">{h[c.key]}</td>)}</tr>)}</tbody></Table>
              </Card>
            )}
          </>
        )}
      </Async>
    </div>
  );
}
