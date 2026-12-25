import { useState } from "react";
import { Link, useOutletContext, useSearchParams } from "react-router-dom";
import { api, type Comparison, type Drift, type EndpointBrief, type ScanBrief } from "../api";
import type { ProjectContext } from "../App";
import { Async, Card, Columns, Empty, EndpointLink, Method, PageHead, Pill, Stat, TabPanel, Table, Tabs, fmtTime, useLoad } from "../ui";

type View = "timeline" | "compare" | "drift";
const label = (s: { created_at: string; profile: string; status: string }) => `${fmtTime(s.created_at)}, ${s.profile}, ${s.status}`;

export function Changes() {
  const { project } = useOutletContext<ProjectContext>();
  const [params, setParams] = useSearchParams();
  const view = (["compare", "drift"].includes(params.get("view") ?? "") ? params.get("view") : "timeline") as View;
  return (
    <div className="page">
      <PageHead title="Changes" lead="What each scan added, how two scans differ, and how the inventory differs from an imported specification." />
      <Tabs label="Changes" value={view} onChange={(v) => setParams({ view: v }, { replace: true })}
        tabs={[{ key: "timeline", label: "Timeline" }, { key: "compare", label: "Compare scans" }, { key: "drift", label: "Specification drift" }]} />
      <TabPanel of={view}>
        {view === "timeline" ? <Timeline id={project.id} total={project.counts.scans} /> : view === "compare" ? <Compare id={project.id} /> : <SpecDrift id={project.id} />}
      </TabPanel>
    </div>
  );
}

function Rows({ id, title, hint, items, total, extra }: { id: string; title: string; hint?: string; items: EndpointBrief[]; total: number; extra?: (i: number) => string }) {
  return (
    <Card title={`${title} (${total})`}>
      {hint && <p className="muted small">{hint}</p>}
      {items.length === 0 ? <p className="muted">None.</p> : (
        <Table className="rows"><thead className="sr"><tr><th>Endpoint</th>{extra && <th>Detail</th>}<th>Validation</th></tr></thead><tbody>{items.map((e, i) => <tr key={`${e.id}${i}`}><td><EndpointLink base={`/p/${id}`} e={e} /></td>{extra && <td className="wrap small">{extra(i)}</td>}<td className="right"><Pill value={e.validation_state} /></td></tr>)}</tbody></Table>
      )}
      {total > items.length && <p className="muted small">First {items.length} shown.</p>}
    </Card>
  );
}

function Timeline({ id, total }: { id: string; total: number }) {
  const timeline = useLoad(() => api.timeline(id), [id]);
  const link = (s: ScanBrief) => <Link to={`/p/${id}/scans/${s.id}`}>{fmtTime(s.created_at)}</Link>;
  return (
    <Async state={timeline}>
      {(rows) => rows.length === 0 ? <Card><Empty title="No scans yet">The timeline starts with the first scan.</Empty></Card> : (
        <>
          <Card><Columns label="Endpoints known after each scan" unit="Known" data={[...rows].reverse().map((r) => ({ name: fmtTime(r.scan.created_at), value: r.known_total, note: `${r.new_count} new` }))} /></Card>
          <Card title="Scans">
            <Table className="wide"><thead><tr><th>Scan</th><th>Profile</th><th>Status</th><th className="nums">Observed</th><th className="nums">New</th><th className="nums">Known after</th><th>What changed</th></tr></thead>
              <tbody>{rows.map((r) => (
                <tr key={r.scan.id}><td>{link(r.scan)}</td><td>{r.scan.profile}</td><td><Pill value={r.scan.status} /></td><td className="nums">{r.observed}</td><td className="nums">{r.new_count}</td><td className="nums">{r.known_total}</td>
                  <td>{r.new.length + r.status_changed.length === 0 ? <span className="muted">no change</span> : (
                    <details><summary>{r.new_count} new, {r.status_changed_count} changed</summary>
                      <div className="map-eps">
                        {r.new.map((e) => <EndpointLink key={e.id} base={`/p/${id}`} e={e} />)}
                        {r.status_changed.map((e) => <span key={`c${e.id}`}><EndpointLink base={`/p/${id}`} e={e} /> <span className="muted">{e.status_before} to {e.status_after}</span></span>)}
                        {r.new_count > r.new.length && <span className="muted small">First {r.new.length} new endpoints shown.</span>}
                        {r.status_changed_count > r.status_changed.length && <span className="muted small">First {r.status_changed.length} status changes shown.</span>}
                      </div></details>
                  )}</td></tr>
              ))}</tbody></Table>
            {total > rows.length && <p className="muted small">The newest {rows.length} of {total} scans.</p>}
          </Card>
        </>
      )}
    </Async>
  );
}

function Compare({ id }: { id: string }) {
  const scans = useLoad(() => api.scans(id, 100), [id]);
  const [pick, setPick] = useState<{ base: string; other: string }>({ base: "", other: "" });
  const items = scans.data?.items ?? [];
  // Newest against the one before it, until someone chooses.
  const base = pick.base || items[1]?.id || "", other = pick.other || items[0]?.id || "";
  // The list is newest first. Whatever is chosen, the older scan is the starting point, or "added" would mean "gone".
  const age = (x: string) => items.findIndex((i) => i.id === x);
  const choose = (a: string, b: string) => setPick(age(a) < age(b) ? { base: b, other: a } : { base: a, other: b });
  return (
    <Async state={scans}>
      {(s) => s.items.length < 2 ? <Card><Empty title="Two scans are needed">Run another scan to compare it with the first.</Empty></Card> : (
        <>
          <Card>
            <div className="form">
              <label>Earlier scan<select value={base} onChange={(e) => choose(e.target.value, other)}>{s.items.map((x) => <option key={x.id} value={x.id}>{label(x)}</option>)}</select></label>
              <label>Later scan<select value={other} onChange={(e) => choose(base, e.target.value)}>{s.items.map((x) => <option key={x.id} value={x.id}>{label(x)}</option>)}</select></label>
            </div>
          </Card>
          {base === other ? <div className="state">Choose two different scans.</div> : <Difference key={`${base} ${other}`} id={id} base={base} other={other} />}
        </>
      )}
    </Async>
  );
}

/** Keyed by what is compared, so a result can never stand under a different selection. */
function Difference({ id, base, other }: { id: string; base: string; other: string }) {
  const result = useLoad<Comparison>(() => api.compare(id, base, other), [id, base, other]);
  return (
    <Async state={result}>
              {(r) => (
                <>
                  {r.caveats.length > 0 && <div className="state warn"><strong>Read this comparison with care.</strong><ul>{r.caveats.map((c) => <li key={c}>{c}</li>)}</ul></div>}
                  <div className="stats">
                    <Stat label="Seen by the earlier scan" value={r.counts.base} /><Stat label="Seen by the later scan" value={r.counts.other} /><Stat label="In both" value={r.counts.common} />
                    <Stat label="Added" value={r.counts.added} /><Stat label="Not seen again" value={r.counts.missing} />
                  </div>
                  <Rows id={id} title="Added" items={r.added} total={r.counts.added} />
                  <Rows id={id} title="Not seen again" hint={r.note} items={r.missing} total={r.counts.missing} />
                  <Rows id={id} title="Different validator status" items={r.status_changed} total={r.counts.status_changed} extra={(i) => `${r.status_changed[i].status_before} to ${r.status_changed[i].status_after}`} />
                </>
              )}
    </Async>
  );
}

function SpecDrift({ id }: { id: string }) {
  const imports = useLoad(() => api.imports(id), [id]);
  const [pick, setPick] = useState("");
  const specs = (imports.data ?? []).filter((i) => i.kind === "openapi");
  const chosen = pick || specs[0]?.id || "";
  return (
    <Async state={imports}>
      {() => specs.length === 0 ? <Card><Empty title="No OpenAPI document imported"><Link to={`/p/${id}/scans`}>Upload one on the Scans page</Link> to compare it with what was discovered.</Empty></Card> : (
        <>
          <Card><label>Specification<select value={chosen} onChange={(e) => setPick(e.target.value)}>{specs.map((x) => <option key={x.id} value={x.id}>{x.name}, imported {fmtTime(x.created_at)}</option>)}</select></label></Card>
          <DriftResult key={chosen} id={id} chosen={chosen} />
        </>
      )}
    </Async>
  );
}

function DriftResult({ id, chosen }: { id: string; chosen: string }) {
  const drift = useLoad<Drift>(() => api.drift(id, chosen), [id, chosen]);
  return (
          <Async state={drift}>
            {(d) => (
              <>
                {d.warnings.length > 0 && <div className="state warn"><ul>{d.warnings.map((w) => <li key={w}>{w}</li>)}</ul></div>}
                <div className="stats">
                  <Stat label="Operations in the document" value={d.counts.spec_operations} /><Stat label="Also discovered" value={d.counts.matched} />
                  <Stat label="Undocumented" value={d.counts.undocumented} /><Stat label="Only in the document" value={d.counts.unobserved} /><Stat label="Authentication differs" value={d.counts.auth_mismatch} />
                </div>
                <p className="muted small">Compared on {d.hosts.join(", ") || "no host"}. {d.note}</p>
                <Rows id={id} title="Undocumented" items={d.undocumented} total={d.counts.undocumented} extra={(i) => `seen by ${d.undocumented[i].sources.join(", ")}`} />
                <Rows id={id} title="Authentication differs" items={d.auth_mismatch} total={d.counts.auth_mismatch} extra={(i) => d.auth_mismatch[i].detail} />
                <Rows id={id} title="Undocumented parameters" items={d.extra_parameters} total={d.counts.extra_parameters} extra={(i) => d.extra_parameters[i].parameters.join(", ")} />
                <Card title={`Only in the document (${d.counts.unobserved})`}>
                  {d.unobserved.length === 0 ? <p className="muted">None.</p> : (
                    <Table><thead className="sr"><tr><th>Operation</th></tr></thead><tbody>{d.unobserved.map((u, i) => <tr key={i}><td><span className="ep"><Method value={u.method} />{u.endpoint_id ? <Link to={`/p/${id}/endpoints/${u.endpoint_id}`}>{u.host}{u.path_template}</Link> : <code>{u.host}{u.path_template}</code>}</span></td></tr>)}</tbody></Table>
                  )}
                </Card>
              </>
            )}
          </Async>
  );
}
