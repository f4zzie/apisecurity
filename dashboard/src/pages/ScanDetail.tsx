import { useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { api, ApiError, type Scan } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Bars, Card, Empty, ErrorNote, PageHead, Pill, Stat, Table, fmtBytes, fmtTime, useAction, useLoad } from "../ui";

const ACTIVE = ["planned", "queued", "running", "cancelling"];
const MOVING = ["queued", "running", "cancelling"];

export function ScanDetail() {
  const { project, meta } = useOutletContext<ProjectContext>();
  const { scanId = "" } = useParams();
  const [live, setLive] = useState(true);
  const scan = useLoad(async () => {
    try {
      const s = await api.scan(project.id, scanId);
      setLive(MOVING.includes(s.status));
      return s;
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) setLive(false);
      throw e;
    }
  }, [project.id, scanId], live ? 1500 : 0);
  const reports = useLoad(() => api.reports(project.id, scanId), [project.id, scanId]);
  const action = useAction();
  const analyst = can(project, "analyst");

  const act = async (name: "start" | "cancel" | "resume") => {
    if (await action.run(() => api.scanAction(project.id, scanId, name))) { setLive(true); scan.reload(); }
  };
  const makeReport = async (format: string) => { if (await action.run(() => api.createReport(project.id, scanId, format))) reports.reload(); };
  const download = async (id: string, name: string) => {
    await action.run(async () => {
      const blob = await api.downloadReport(project.id, id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = name; a.click();
      URL.revokeObjectURL(url);
    });
  };

  return (
    <div className="page">
      <Link to=".." relative="path" className="crumb">Back to scans</Link>
      <Async state={scan}>
        {(s: Scan) => {
          const cov = s.coverage;
          const budget = cov.request_budget;
          return (
            <>
              <PageHead name={`${s.profile} scan`} title={<>{s.profile[0].toUpperCase() + s.profile.slice(1)} scan <Pill value={s.status} /></>} lead={`${fmtTime(s.started_at ?? s.created_at)}${s.requested_by && `, requested by ${s.requested_by}`}`}>
                  {analyst && s.status === "planned" && <button className="btn primary" onClick={() => act("start")} disabled={action.pending}>Start</button>}
                  {analyst && ["queued", "running"].includes(s.status) && <button className="btn danger" onClick={() => act("cancel")} disabled={action.pending}>Cancel scan</button>}
                  {analyst && s.status === "failed" && <button className="btn" onClick={() => act("resume")} disabled={action.pending}>Resume</button>}
              </PageHead>
              <ErrorNote error={action.error} />
              {s.status === "cancelling" && <div className="state warn" role="status">Cancellation requested. In-flight requests are being stopped.</div>}
              {s.status === "cancelled" && <div className="state">This scan was cancelled. Results up to that point are kept.</div>}
              {s.error && <div className="state error" role="alert"><strong>Scan failed.</strong> {s.error}</div>}
              <div className="stats">
                <Stat label="Endpoints" value={cov.endpoints_total ?? "—"} />
                <Stat label="Validated" value={cov.endpoints_validated ?? "—"} hint="confirmed to exist" />
                <Stat label="Requests" value={budget ? `${budget.used} / ${budget.limit}` : "—"} hint="used of budget" />
                <Stat label="Security tests" value="not run" hint="not implemented" />
              </div>

              <Card title="Limitations">
                <ul className="limits">{s.limitations.map((l, i) => <li key={i} className={l.startsWith("Security testing") ? "strong" : ""}>{l}</li>)}</ul>
              </Card>

              <div className="two-col">
                <Card title="Progress">
                  <ol className="stages">
                    {Object.entries(s.stages).length === 0 && <li className="muted">Waiting for a worker…</li>}
                    {Object.entries(s.stages).map(([name, st]) => <li key={name}><span>{name.replace(/_/g, " ")}</span><Pill value={st} /></li>)}
                  </ol>
                  <dl className="kv">
                    <dt>Started</dt><dd>{fmtTime(s.started_at)}</dd><dt>Finished</dt><dd>{fmtTime(s.finished_at)}</dd>
                    <dt>Requested by</dt><dd>{s.requested_by || "—"}</dd><dt>Configuration</dt><dd><code>sha256:{s.config_hash.slice(0, 16)}…</code></dd>
                  </dl>
                </Card>
                <Card title="Coverage">
                  {cov.source_contribution && Object.keys(cov.source_contribution).length ? (
                    <>
                      <h3>Endpoints per source</h3><Bars data={cov.source_contribution} />
                      <h3>Validation</h3><Bars data={cov.endpoints_by_validation_state ?? {}} total={cov.endpoints_total} />
                    </>
                  ) : <Empty title="No coverage yet">Coverage appears when the scan finishes.</Empty>}
                  <p className="muted small">Coverage measures discovery only. {meta.security_testing.statement}</p>
                </Card>
              </div>

              <Card title="Adapters">
                {s.adapters.length === 0 ? <Empty title="No adapter has run yet" /> : (
                  <Table className={s.adapters.some((a) => a.error) ? "wide" : undefined}><thead><tr><th>Adapter</th><th>Stage</th><th>Status</th><th>Version</th><th className="nums">Events</th><th className="nums">Time</th>{s.adapters.some((a) => a.error) && <th>Detail</th>}</tr></thead>
                    <tbody>{s.adapters.map((a, i) => (
                      <tr key={i}><td>{a.adapter}</td><td>{a.stage.replace(/_/g, " ")}</td><td><Pill value={a.status} /></td><td className="wrap">{a.version || "—"}</td><td className="nums">{a.events}</td><td className="nums">{(a.duration_ms / 1000).toFixed(1)}&nbsp;s</td>{s.adapters.some((x) => x.error) && <td className="wrap">{a.error}</td>}</tr>
                    ))}</tbody></Table>
                )}
              </Card>

              <Card title="Reports" actions={analyst && !ACTIVE.includes(s.status) ? meta.report_formats.map((f) => <button key={f} className="btn small" onClick={() => makeReport(f)} disabled={action.pending}>Generate {f.toUpperCase()}</button>) : null}>
                <Async state={reports}>
                  {(list) => list.length === 0 ? <Empty title="No reports generated">{ACTIVE.includes(s.status) ? "Reports can be generated when the scan has finished." : "Choose a format above."}</Empty> : (
                    <Table><thead><tr><th>Format</th><th>Created</th><th>Size</th><th>SHA-256</th><th /></tr></thead>
                      <tbody>{list.map((r) => <tr key={r.id}><td>{r.format.toUpperCase()}</td><td>{fmtTime(r.created_at)}</td><td>{fmtBytes(r.size)}</td><td><code>{r.sha256.slice(0, 16)}…</code></td><td className="right"><button className="btn small" onClick={() => download(r.id, r.name)}>Download</button></td></tr>)}</tbody></Table>
                  )}
                </Async>
                <p className="muted small">Every report states that no security testing was performed and lists reconnaissance results only.</p>
              </Card>
            </>
          );
        }}
      </Async>
    </div>
  );
}
