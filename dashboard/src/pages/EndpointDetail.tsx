import { Link, useOutletContext, useParams } from "react-router-dom";
import { api } from "../api";
import type { ProjectContext } from "../App";
import { Async, Card, Empty, Pill, fmtTime, useLoad } from "../ui";

export function EndpointDetail() {
  const { project } = useOutletContext<ProjectContext>();
  const { endpointId = "" } = useParams();
  const ep = useLoad(() => api.endpoint(project.id, endpointId), [project.id, endpointId]);
  return (
    <div className="page">
      <Link to=".." relative="path" className="crumb">← Endpoint inventory</Link>
      <Async state={ep}>
        {(e) => (
          <>
            <div className="page-head"><h1><code>{e.method}</code> {e.path_template}</h1><Pill value={e.validation_state} /></div>
            <Card title="Summary">
              <dl className="kv">
                <dt>Canonical URL</dt><dd><code>{e.canonical_url}</code></dd>
                <dt>First reported as</dt><dd><code>{e.original_url}</code></dd>
                <dt>Origin</dt><dd><Pill value={e.source_classification} tone="" /> {e.method_assumed && <span className="muted">method not stated by the source (GET assumed)</span>}</dd>
                <dt>Validation</dt><dd><Pill value={e.validation_state} /> <span className="muted">{String(e.response_fingerprints?.reason ?? "")}</span></dd>
                <dt>Path template</dt><dd>{e.template_evidence === "none" ? "literal path (no evidence of parameters)" : `inferred from ${e.template_evidence.replace(/_/g, " ")}`}</dd>
                <dt>API type</dt><dd>{e.api_type}</dd>
                <dt>Authentication</dt><dd>{e.auth_requirements.join(", ") || "not known"}</dd>
                <dt>First / last seen</dt><dd>{fmtTime(e.first_seen)} / {fmtTime(e.last_seen)}</dd>
                <dt>Confidence</dt><dd><strong>{e.confidence.toFixed(2)}</strong><ul className="plain">{e.confidence_factors.map((f, i) => <li key={i}>{f}</li>)}</ul></dd>
              </dl>
            </Card>
            <Card title={`Parameters (${e.parameters.length})`}>
              {e.parameters.length === 0 ? <Empty title="No parameters recorded" /> : (
                <table><thead><tr><th>Name</th><th>In</th><th>Required</th><th>Type</th><th>Observed value kinds</th><th>Sources</th></tr></thead>
                  <tbody>{e.parameters.map((p, i) => <tr key={i}><td><code>{p.name}</code></td><td>{p.in}</td><td>{p.required ? "yes" : "no"}</td><td>{p.type ?? "—"}</td><td>{p.value_classes.join(", ") || "—"}</td><td>{p.sources.join(", ")}</td></tr>)}</tbody></table>
              )}
              <p className="muted small">Parameter values are never stored; only their kind (integer, uuid, …).</p>
            </Card>
            <Card title={`Discovery provenance (${e.observations?.length ?? 0} observations)`}>
              <p className="muted">Every source that reported this endpoint. Observations are never merged away.</p>
              <table><thead><tr><th>Observed</th><th>Source</th><th>Kind of evidence</th><th>Reported URL</th><th>Status</th><th>Raw event</th></tr></thead>
                <tbody>{(e.observations ?? []).map((o, i) => (
                  <tr key={i}><td>{fmtTime(o.source_timestamp ?? o.observed_at)}</td><td>{o.source}</td><td><Pill value={o.classification} tone="" /></td>
                    <td className="wrap"><code>{o.original_url}{o.query && !o.original_url.includes("?") ? `?${o.query}` : ""}</code></td><td>{o.status_code ?? "—"}</td>
                    <td>{o.event ? <details><summary><code>{o.event.content_hash.slice(0, 10)}…</code></summary><pre>{JSON.stringify(o.event.raw, null, 2)}</pre></details> : "—"}</td></tr>
                ))}</tbody></table>
            </Card>
          </>
        )}
      </Async>
    </div>
  );
}
