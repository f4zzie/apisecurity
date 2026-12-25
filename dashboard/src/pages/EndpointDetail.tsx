import { Link, useOutletContext, useParams } from "react-router-dom";
import { api } from "../api";
import type { ProjectContext } from "../App";
import { Async, Auth, Card, Empty, EndpointLink, Method, PageHead, Pill, Table, fmtTime, useLoad, words } from "../ui";

export function EndpointDetail() {
  const { project } = useOutletContext<ProjectContext>();
  const { endpointId = "" } = useParams();
  const ep = useLoad(() => api.endpoint(project.id, endpointId), [project.id, endpointId]);
  const base = `/p/${project.id}`;
  const schemas = (list: { content_type: string; source: string; schema: unknown; status?: string }[]) => list.map((s, i) => (
    <details key={i}><summary>{s.status && `${s.status}, `}{s.content_type} <span className="muted">from {s.source}</span></summary><pre>{JSON.stringify(s.schema, null, 2)}</pre></details>
  ));
  return (
    <div className="page">
      <Link to=".." relative="path" className="crumb">Back to endpoints</Link>
      <Async state={ep}>
        {(e) => (
          <>
            <PageHead name={`${e.method} ${e.path_template}`} title={<><Method value={e.method} /> {e.path_template} <Pill value={e.validation_state} /></>} lead={e.host} />
            <div className="two-col">
              <Card title="Summary">
                <dl className="kv">
                  <dt>Canonical URL</dt><dd><code>{e.canonical_url}</code></dd>
                  <dt>First reported as</dt><dd><code>{e.original_url}</code></dd>
                  <dt>Origin</dt><dd>{words(e.source_classification)} {e.method_assumed && <span className="muted">method not stated by the source (GET assumed)</span>}</dd>
                  <dt>Validation</dt><dd>{words(e.validation_state)} <span className="muted">{String(e.response_fingerprints?.reason ?? "")}</span></dd>
                  <dt>Path template</dt><dd>{e.template_evidence === "none" ? "literal path (no evidence of parameters)" : `inferred from ${words(e.template_evidence)}`}</dd>
                  <dt>API type</dt><dd>{e.api_type}</dd>
                  <dt>First and last seen</dt><dd>{fmtTime(e.first_seen)}<br />{fmtTime(e.last_seen)}</dd>
                  <dt>Confidence</dt><dd><strong>{e.confidence.toFixed(2)}</strong><ul className="plain">{e.confidence_factors.map((f, i) => <li key={i}>{f}</li>)}</ul></dd>
                </dl>
              </Card>
              <Card title="Authentication">
                <p><Auth value={e.auth_class} /></p>
                <p className="muted">{e.auth_class_description}</p>
                <dl className="kv"><dt>Recorded evidence</dt><dd>{e.auth_requirements.join(", ") || "none"}</dd></dl>
                {(e.history?.length ?? 0) > 0 && (
                  <>
                    <h3>Seen by scan</h3>
                    <Table><thead><tr><th>Scan</th><th>Sources</th><th className="nums">Validator status</th></tr></thead>
                      <tbody>{e.history.map((h) => <tr key={h.scan.id}><td><Link to={`${base}/scans/${h.scan.id}`}>{fmtTime(h.scan.created_at)}</Link></td><td className="small wrap">{h.sources.join(", ")}</td><td className="nums">{h.status ?? "—"} {h.status_changed && <Pill value="changed" tone="warn" />}</td></tr>)}</tbody></Table>
                  </>
                )}
              </Card>
            </div>
            <Card title={`Parameters (${e.parameters.length})`}>
              {e.parameters.length === 0 ? <Empty title="No parameters recorded" /> : (
                <Table><thead><tr><th>Name</th><th>In</th><th>Required</th><th>Type</th><th>Value kinds</th><th>Sources</th></tr></thead>
                  <tbody>{e.parameters.map((p, i) => <tr key={i}><td><code>{p.name}</code></td><td>{p.in}</td><td>{p.required ? "yes" : "no"}</td><td>{p.type ?? "—"}</td><td>{p.value_classes.join(", ") || "—"}</td><td>{p.sources.join(", ")}</td></tr>)}</tbody></Table>
              )}
              <p className="muted small">Parameter values are never stored; only their kind (integer, uuid, …).</p>
            </Card>
            {((e.request_schemas?.length ?? 0) > 0 || (e.response_schemas?.length ?? 0) > 0) && (
              <Card title="Schemas">
                <div className="two-col">
                  <div><h3>Request</h3>{e.request_schemas.length ? schemas(e.request_schemas) : <p className="muted">None recorded.</p>}</div>
                  <div><h3>Response</h3>{e.response_schemas.length ? schemas(e.response_schemas) : <p className="muted">None recorded.</p>}</div>
                </div>
              </Card>
            )}
            {(e.related?.length ?? 0) > 0 && (
              <Card title="Same resource" actions={<Link className="btn small" to={`${base}/structure`}>Structure</Link>}>
                <div className="map-eps">{e.related.map((r) => <EndpointLink key={r.id} base={base} e={r} />)}</div>
              </Card>
            )}
            <Card title={`Discovery provenance (${e.observations?.length ?? 0} observations)`}>
              <p className="muted">Every source that reported this endpoint. Observations are never merged away.</p>
              <Table><thead><tr><th>Observed</th><th>Source</th><th>Kind of evidence</th><th>Reported URL</th><th>Status</th><th>Raw event</th></tr></thead>
                <tbody>{(e.observations ?? []).map((o, i) => (
                  <tr key={i}><td>{fmtTime(o.source_timestamp ?? o.observed_at)}</td><td>{o.source}</td><td>{words(o.classification)}</td>
                    <td className="wrap"><code>{o.original_url}{o.query && !o.original_url.includes("?") ? `?${o.query}` : ""}</code></td><td>{o.status_code ?? "—"}</td>
                    <td>{o.event ? <details><summary><code>{o.event.content_hash.slice(0, 10)}…</code></summary><pre>{JSON.stringify(o.event.raw, null, 2)}</pre></details> : "—"}</td></tr>
                ))}</tbody></Table>
            </Card>
          </>
        )}
      </Async>
    </div>
  );
}
