import { type FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useOutletContext } from "react-router-dom";
import { api } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Card, Empty, ErrorNote, PageHead, Pager, Pill, Table, fmtTime, useAction, useLoad } from "../ui";

export function Scans() {
  const { project, meta } = useOutletContext<ProjectContext>();
  const [offset, setOffset] = useState(0);
  const [moving, setMoving] = useState(false);
  const scans = useLoad(() => api.scans(project.id, 25, offset), [project.id, offset], moving ? 5000 : 0);
  const active = scans.data?.items?.some((x) => ["queued", "running", "cancelling"].includes(x.status)) ?? false;
  useEffect(() => { setMoving(active); }, [active]);
  const imports = useLoad(() => api.imports(project.id), [project.id]);
  const [profile, setProfile] = useState("standard");
  const [budget, setBudget] = useState("");
  const [rps, setRps] = useState("");
  const [disable, setDisable] = useState("");
  const [enable, setEnable] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [kind, setKind] = useState("openapi");
  const [file, setFile] = useState<File | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [uploadNote, setUploadNote] = useState("");
  const action = useAction();
  const upload = useAction();
  const navigate = useNavigate();
  const analyst = can(project, "analyst");
  const selected = meta.profiles.find((p) => p.name === profile);
  const list = (v: string) => v.split(/[\s,]+/).filter(Boolean);

  const start = async (e: FormEvent) => {
    e.preventDefault();
    const budgets: Record<string, number> = {};
    if (budget) budgets.total_requests = Number(budget);
    if (rps) budgets.per_host_rps = Number(rps);
    let id = "";
    const ok = await action.run(async () => {
      id = (await api.planScan(project.id, { profile, budgets, enable: list(enable), disable: list(disable), import_ids: picked, start: true })).id;
    });
    if (ok) navigate(id);
  };
  const doUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    const ok = await upload.run(async () => {
      const r = await api.uploadImport(project.id, kind, file, baseUrl);
      setUploadNote(`Imported ${r.events} observation(s).${r.warnings.length ? " " + r.warnings.join(" ") : ""}`);
      setPicked((p) => [...p, r.artifact_id]);
    });
    if (ok) { setFile(null); imports.reload(); }
  };

  return (
    <div className="page">
      <PageHead title="Scans" lead="Discovery runs over the scope you defined. Each one keeps its configuration, limits and results." />
      {analyst && (
        <Card title="New reconnaissance scan">
          {!project.authorization_acknowledged && <div className="state warn">Record the project's authorisation on the Overview tab before scanning.</div>}
          <form className="form" onSubmit={start}>
            <label>Profile
              <select value={profile} onChange={(e) => setProfile(e.target.value)}>{meta.profiles.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}</select>
              <small>{selected?.description}</small>
            </label>
            <label>Request budget<input type="number" min={0} placeholder={String(selected?.limits.total_requests ?? "default")} value={budget} onChange={(e) => setBudget(e.target.value)} /><small>total requests this scan may send</small></label>
            <details className="more wide"><summary>Limits and adapters</summary><div className="form">
            <label>Requests per second, per host<input type="number" min={0} step="0.5" placeholder="5" value={rps} onChange={(e) => setRps(e.target.value)} /></label>
            <label>Disable adapters<input placeholder="e.g. crtsh, katana" value={disable} onChange={(e) => setDisable(e.target.value)} /></label>
            <label>Enable optional adapters<input placeholder="e.g. ffuf" value={enable} onChange={(e) => setEnable(e.target.value)} /><small>guessing tools run only when named here</small></label>
            </div></details>
            <div className="wide">
              <span className="field-label">Imported documents to include</span>
              <Async state={imports}>{(docs) => docs.length === 0 ? <span className="muted">None uploaded yet.</span> : (
                <div className="checks">{docs.map((d) => (
                  <label key={d.id} className="check"><input type="checkbox" checked={picked.includes(d.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, d.id] : picked.filter((x) => x !== d.id))} /> {d.name} <span className="muted">({d.kind})</span></label>
                ))}</div>
              )}</Async>
            </div>
            <div className="wide muted small">Adapters in this profile: {selected?.adapters.join(", ") || "none (custom)"}. {selected && !selected.contacts_target && "This profile sends nothing to the target."}</div>
            <ErrorNote error={action.error} />
            <div><button className="btn primary" disabled={action.pending || !project.authorization_acknowledged}>{action.pending ? "Starting…" : "Start scan"}</button></div>
          </form>
        </Card>
      )}
      {analyst && (
        <Card title="Specifications and captures">
          <form className="inline-form" onSubmit={doUpload}>
            <span className="field-label">Upload a specification or proxy capture</span>
            <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Import kind">{meta.import_kinds.map((k) => <option key={k}>{k}</option>)}</select>
            <input type="file" required onChange={(e) => setFile(e.target.files?.[0] ?? null)} aria-label="File" />
            <input placeholder="Base URL (optional)" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} aria-label="Base URL" />
            <button className="btn" disabled={upload.pending || !file}>Upload</button>
          </form>
          <p className="muted small">Documents are parsed, never executed. Remote references are not fetched and embedded scripts are ignored.</p>
          {uploadNote && <div className="state">{uploadNote}</div>}
          <ErrorNote error={upload.error} />
        </Card>
      )}
      <Card title="Scan history">
        <Async state={scans}>
          {(s) => s.items.length === 0 ? <Empty title="No scans yet">{analyst ? "Start one above." : "An analyst can start a scan."}</Empty> : (
            <>
              <Table className="wide"><thead><tr><th>Created</th><th>Profile</th><th>Status</th><th>Stage</th><th className="nums">Endpoints</th><th className="nums">Validated</th><th className="nums">Requests</th><th>By</th></tr></thead>
                <tbody>{s.items.map((x) => (
                  <tr key={x.id}><td><Link to={x.id}>{fmtTime(x.created_at)}</Link></td><td>{x.profile}</td><td><Pill value={x.status} /></td><td>{x.stage.replace(/_/g, " ") || "—"}</td>
                    <td className="nums">{x.endpoints_total ?? "—"}</td><td className="nums">{x.endpoints_validated ?? "—"}</td><td className="nums">{x.requests_used ?? "—"}</td><td>{x.requested_by}</td></tr>
                ))}</tbody></Table>
              <Pager total={s.total} limit={s.limit} offset={s.offset} onChange={setOffset} />
            </>
          )}
        </Async>
      </Card>
    </div>
  );
}
