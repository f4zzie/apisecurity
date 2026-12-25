import { useLayoutEffect, useRef, useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { api, type ResourceGroup, type Structure } from "../api";
import type { ProjectContext } from "../App";
import { Async, Auth, Card, Empty, EndpointLink, Method, PageHead, Table, useLoad } from "../ui";

const MAX_NODES = 40;

export function StructurePage() {
  const { project } = useOutletContext<ProjectContext>();
  const structure = useLoad(() => api.structure(project.id), [project.id]);
  return (
    <div className="page">
      <PageHead title="Structure" lead="Hosts, the resources under them, and the identifiers resources have in common. Built from paths and parameter names in the inventory." />
      <Async state={structure}>
        {(s) => s.groups.length === 0 ? <Card><Empty title="No endpoints discovered yet">Run a scan or import a specification.</Empty></Card> : <Map key={s.groups.length} data={s} base={`/p/${project.id}`} />}
      </Async>
    </div>
  );
}

function Map({ data, base }: { data: Structure; base: string }) {
  const [filter, setFilter] = useState("");
  const matching = data.groups.filter((g) => `${g.host} ${g.name}`.toLowerCase().includes(filter.trim().toLowerCase()));
  const groups = matching.slice(0, MAX_NODES);
  const largest = (list: ResourceGroup[]) => list.reduce((a, b) => (b.count > a.count ? b : a));
  const [picked, setPicked] = useState(() => largest(data.groups).id);
  const selected: ResourceGroup | undefined = groups.find((g) => g.id === picked) ?? (groups.length ? largest(groups) : undefined);
  const hosts = [...new Set(groups.map((g) => g.host))];
  const endpointsOf = (host: string) => matching.reduce((n, g) => (g.host === host ? n + g.count : n), 0); // counted like the resources beside it
  const shared = data.shared_identifiers.filter((l) => selected && l.groups.includes(selected.id));
  const linked = new Set(shared.flatMap((l) => l.groups));

  // Lines are drawn between the rendered boxes, so they follow any wrapping or font size.
  const box = useRef<HTMLDivElement>(null);
  const detail = useRef<HTMLDivElement>(null);
  const [paths, setPaths] = useState<{ d: string; kind: string }[]>([]);
  const layout = `${groups.map((g) => g.id).join()}|${selected?.id}|${shared.map((l) => l.identifier).join()}`;
  useLayoutEffect(() => {
    const draw = () => {
      const root = box.current;
      if (!root) return;
      const origin = root.getBoundingClientRect();
      const at = (id: string) => {
        const r = [...root.querySelectorAll<HTMLElement>("[data-node]")].find((n) => n.dataset.node === id)?.getBoundingClientRect();
        return r && { left: r.left - origin.left, right: r.right - origin.left, y: r.top - origin.top + r.height / 2 };
      };
      const out: { d: string; kind: string }[] = [];
      for (const g of groups) {
        const a = at(`host:${g.host}`), b = at(g.id);
        if (a && b) out.push({ d: `M${a.right} ${a.y}C${a.right + 36} ${a.y} ${b.left - 36} ${b.y} ${b.left} ${b.y}`, kind: g.id === selected?.id ? "on" : "" });
      }
      const from = selected && at(selected.id);
      if (from) for (const id of linked) {
        const to = id === selected.id ? undefined : at(id);
        if (to) out.push({ d: `M${from.right} ${from.y}C${from.right + 44} ${from.y} ${to.right + 44} ${to.y} ${to.right} ${to.y}`, kind: "shared" });
      }
      setPaths(out);
    };
    draw();
    window.addEventListener("resize", draw);
    return () => window.removeEventListener("resize", draw);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout]);

  return (
    <>
      <Card title="Map" actions={<input type="search" aria-label="Filter resources" placeholder="Filter resources" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
        {!selected ? <Empty title="No resource matches" /> : (
          <div className="map" ref={box}>
            <svg aria-hidden="true">{paths.map((p, i) => <path key={i} d={p.d} className={p.kind} />)}</svg>
            <div className="map-tree">
              <div className="map-host heads"><h3>Hosts</h3><h3>Resources</h3></div>
              {hosts.map((h) => (
                <div key={h} className="map-host" role="group" aria-label={h}>
                  <div className="node" data-node={`host:${h}`} title={h}><span>{h}</span><span className="n">{endpointsOf(h)}<span className="sr"> endpoints</span></span></div>
                  <div className="map-res">{groups.filter((g) => g.host === h).map((g) => (
                <button key={g.id} type="button" data-node={g.id} className={`node ${linked.has(g.id) && g.id !== selected.id ? "linked" : ""}`} aria-pressed={g.id === selected.id} title={`${g.host}/${g.name}`} aria-label={`${g.name}, ${g.count} endpoint${g.count === 1 ? "" : "s"}`} onClick={() => { setPicked(g.id); detail.current?.scrollIntoView?.({ block: "nearest" }); }}>
                  <span>{g.name}</span><span className="n">{g.count}</span>
                </button>
                  ))}</div>
                </div>
              ))}
            </div>
            <div className="map-detail" ref={detail}>
              <h3>{selected.name}, {selected.count} endpoint{selected.count === 1 ? "" : "s"}</h3>
              <div className="map-eps">{selected.endpoints.map((e) => <EndpointLink key={e.id} base={base} e={e} />)}</div>
              {selected.count > selected.endpoints.length && <p className="muted small">First {selected.endpoints.length} shown.</p>}
              <h3>Shared identifiers</h3>
              {shared.length === 0 ? <p className="muted small">No parameter name here is used by another resource.</p> : (
                <ul className="plain">{shared.map((l) => <li key={l.identifier}><code>{l.identifier}</code> also in {l.groups.filter((g) => g !== selected.id).map((g) => g.split("|")[1]).join(", ")}</li>)}</ul>
              )}
            </div>
          </div>
        )}
        {matching.length > MAX_NODES && <p className="muted small">Showing {MAX_NODES} of {matching.length} resources. Filter to see the others.</p>}
        {data.shared_identifiers.length > 0 && <p className="muted small">Dashed lines join resources that use the same parameter name. That is a naming match, not proof that they are related.</p>}
      </Card>
      <Card title="Resources">
        <Table><thead><tr><th>Resource</th><th>Host</th><th>Methods</th><th>Authentication</th><th className="nums">Endpoints</th></tr></thead>
          <tbody>{matching.map((g) => (
            <tr key={g.id}><td><button type="button" className="textlink" onClick={() => { if (!groups.includes(g)) setFilter(g.name); setPicked(g.id); box.current?.scrollIntoView?.({ block: "start" }); }}>{g.name}</button></td><td className="wrap"><Link to={`${base}/endpoints?host=${encodeURIComponent(g.host)}`}>{g.host}</Link></td>
              <td><span className="chips">{g.methods.map((m) => <Method key={m} value={m} />)}</span></td>
              <td><span className="chips">{Object.keys(g.auth).map((a) => <Auth key={a} value={a as keyof typeof g.auth} />)}</span></td><td className="nums">{g.count}</td></tr>
          ))}</tbody></Table>
      </Card>
    </>
  );
}
