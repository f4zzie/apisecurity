import { type FormEvent, useEffect, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { api } from "../api";
import { can, type ProjectContext } from "../App";
import { AUTH_LABEL, Async, Bars, Card, Empty, EndpointLink, ErrorNote, PageHead, Pill, Stat, Table, fmtNum, fmtTime, useAction, useLoad } from "../ui";

export function Overview() {
  const { project, reloadProject, meta } = useOutletContext<ProjectContext>();
  const scans = useLoad(() => api.scans(project.id, 5), [project.id]);
  const facets = useLoad(() => api.facets(project.id), [project.id]);
  const timeline = useLoad(() => api.timeline(project.id), [project.id]);
  const [statement, setStatement] = useState("");
  const action = useAction();
  const base = `/p/${project.id}`;
  useEffect(() => { reloadProject(); }, [reloadProject]); // scans and imports change the counts
  const authorize = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.authorize(project.id, statement))) reloadProject();
  };
  const c = project.counts;
  // The next thing this project needs before it can produce anything, taken from its own state.
  const next = !project.authorization_acknowledged ? null
    : c.scope_rules === 0 ? { to: "scope", text: "Define what may be contacted", label: "Set scope" }
      : c.scans === 0 ? { to: "scans", text: "Scope and authorisation are in place", label: "Plan the first scan" } : null;
  const latest = timeline.data?.find((t) => t.new_count > 0);
  return (
    <div className="page">
      <PageHead title={project.name} lead={project.description || "What has been discovered so far, and how much of it was confirmed."}>
        {next && <><span className="muted">{next.text}.</span><Link className="btn primary" to={next.to}>{next.label}</Link></>}
      </PageHead>

      {!project.authorization_acknowledged && (
        <Card title="Authorisation needed">
          {can(project, "admin") ? (
            <form className="form" onSubmit={authorize}>
              <p className="wide">Scans cannot be planned until someone records that testing this scope is authorised.</p>
              <label className="wide">Authorisation statement
                <textarea required minLength={20} rows={3} value={statement} onChange={(e) => setStatement(e.target.value)} placeholder="Who authorised testing, of what, and until when" />
              </label>
              <ErrorNote error={action.error} />
              <div><button className="btn primary" disabled={action.pending}>Record authorisation</button></div>
            </form>
          ) : <p><Pill value="missing" tone="warn" /> A project admin must record the authorisation before any scan can run.</p>}
        </Card>
      )}

      <div className="stats">
        <Stat label="Endpoints" value={fmtNum(c.endpoints)} />
        <Async state={facets}>{(f) => <Stat label="Validated" value={fmtNum((f.validation?.live ?? 0) + (f.validation?.auth_required ?? 0))} hint="confirmed against the target" />}</Async>
        <Stat label="Assets" value={fmtNum(c.assets)} hint="host and port" />
        <Stat label="Scans" value={fmtNum(c.scans)} />
        <Stat label="Security findings" value="n/a" hint="no security tests exist" />
      </div>

      <div className="two-col">
        <Card title="How endpoints were found">
          <Async state={facets}>{(f) => Object.keys(f.source ?? {}).length ? <Bars data={f.source} /> : <Empty title="Nothing discovered yet">Run a scan or import a specification.</Empty>}</Async>
        </Card>
        <Card title="Validation state">
          <Async state={facets}>{(f) => Object.keys(f.validation ?? {}).length ? <Bars data={f.validation} /> : <Empty title="No endpoints yet" />}</Async>
          <p className="muted small">Only “live” and “auth required” endpoints were confirmed to exist. {meta.security_testing.statement}</p>
        </Card>
        <Card title="Authentication evidence" actions={<Link className="btn small" to="coverage">Details</Link>}>
          <Async state={facets}>{(f) => Object.keys(f.auth ?? {}).length
            ? <Bars data={Object.fromEntries(Object.entries(f.auth).map(([k, v]) => [AUTH_LABEL[k as keyof typeof AUTH_LABEL] ?? k, v]))} />
            : <Empty title="No endpoints yet" />}</Async>
        </Card>
        <Card title="Newest endpoints" actions={<Link className="btn small" to="changes">All changes</Link>}>
          <Async state={timeline}>{() => latest ? (
            <>
              <p className="muted small">First seen by the {latest.scan.profile} scan of {fmtTime(latest.scan.created_at)}: {latest.new_count} new.</p>
              <div className="map-eps">{latest.new.slice(0, 7).map((e) => <EndpointLink key={e.id} base={base} e={e} />)}</div>
            </>
          ) : <Empty title="No scan has added endpoints yet" />}</Async>
        </Card>
      </div>

      <Card title="Recent scans" actions={<Link className="btn small" to="scans">All scans</Link>}>
        <Async state={scans}>
          {(s) => s.items.length === 0 ? <Empty title="No scans yet"><Link to="scans">Plan the first scan</Link></Empty> : (
            <Table><thead><tr><th>Started</th><th>Profile</th><th>Status</th><th className="nums">Endpoints</th><th className="nums">Validated</th></tr></thead>
              <tbody>{s.items.map((x) => (
                <tr key={x.id}><td><Link to={`scans/${x.id}`}>{fmtTime(x.started_at ?? x.created_at)}</Link></td><td>{x.profile}</td>
                  <td><Pill value={x.status} /></td><td className="nums">{x.endpoints_total ?? "—"}</td><td className="nums">{x.endpoints_validated ?? "—"}</td></tr>
              ))}</tbody></Table>
          )}
        </Async>
      </Card>

      {project.authorization_acknowledged && (
        <Card title="Authorisation">
          <p><Pill value="recorded" tone="ok" /> {project.authorization_statement}</p>
          <p className="muted small">{project.authorization_acknowledged_by}, {fmtTime(project.authorization_acknowledged_at)}</p>
        </Card>
      )}
    </div>
  );
}
