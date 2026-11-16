import { type FormEvent, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { api } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Bars, Card, Empty, ErrorNote, Pill, Stat, fmtTime, useAction, useLoad } from "../ui";

export function Overview() {
  const { project, reloadProject, meta } = useOutletContext<ProjectContext>();
  const scans = useLoad(() => api.scans(project.id, 5), [project.id]);
  const facets = useLoad(() => api.facets(project.id), [project.id]);
  const [statement, setStatement] = useState("");
  const action = useAction();
  const authorize = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.authorize(project.id, statement))) reloadProject();
  };
  return (
    <div className="page">
      <div className="stats">
        <Stat label="Endpoints discovered" value={project.counts.endpoints} />
        <Async state={facets}>{(f) => <Stat label="Validated against target" value={(f.validation?.live ?? 0) + (f.validation?.auth_required ?? 0)} hint="returned a distinguishable response" />}</Async>
        <Stat label="Assets" value={project.counts.assets} />
        <Stat label="Scans" value={project.counts.scans} />
        <Stat label="Security findings" value="n/a" hint="no security tests exist" />
      </div>

      <Card title="Authorisation">
        {project.authorization_acknowledged ? (
          <p><Pill value="recorded" tone="ok" /> {project.authorization_statement}
            <span className="muted"> — {project.authorization_acknowledged_by}, {fmtTime(project.authorization_acknowledged_at)}</span></p>
        ) : can(project, "admin") ? (
          <form className="form" onSubmit={authorize}>
            <p className="wide">Scans cannot be planned until someone records that testing this scope is authorised.</p>
            <label className="wide">Authorisation statement
              <textarea required minLength={20} rows={3} value={statement} onChange={(e) => setStatement(e.target.value)} placeholder="Who authorised testing, of what, and until when" />
            </label>
            <ErrorNote error={action.error} />
            <div><button className="btn primary" disabled={action.pending}>Record authorisation</button></div>
          </form>
        ) : (
          <p><Pill value="missing" tone="warn" /> A project admin must record the authorisation before any scan can run.</p>
        )}
      </Card>

      <div className="two-col">
        <Card title="How endpoints were found">
          <Async state={facets}>{(f) => Object.keys(f.source ?? {}).length ? <Bars data={f.source} /> : <Empty title="Nothing discovered yet">Run a scan or import a specification.</Empty>}</Async>
        </Card>
        <Card title="Validation state">
          <Async state={facets}>{(f) => Object.keys(f.validation ?? {}).length ? <Bars data={f.validation} /> : <Empty title="No endpoints yet" />}</Async>
          <p className="muted small">Only “live” and “auth required” endpoints were confirmed to exist. {meta.security_testing.statement}</p>
        </Card>
      </div>

      <Card title="Recent scans" actions={<Link className="btn small" to="scans">All scans</Link>}>
        <Async state={scans}>
          {(s) => s.items.length === 0 ? <Empty title="No scans yet"><Link to="scans">Plan the first scan</Link></Empty> : (
            <table><thead><tr><th>Started</th><th>Profile</th><th>Status</th><th>Endpoints</th><th>Validated</th></tr></thead>
              <tbody>{s.items.map((x) => (
                <tr key={x.id}><td><Link to={`scans/${x.id}`}>{fmtTime(x.started_at ?? x.created_at)}</Link></td><td>{x.profile}</td>
                  <td><Pill value={x.status} /></td><td>{x.endpoints_total ?? "—"}</td><td>{x.endpoints_validated ?? "—"}</td></tr>
              ))}</tbody></table>
          )}
        </Async>
      </Card>
    </div>
  );
}
