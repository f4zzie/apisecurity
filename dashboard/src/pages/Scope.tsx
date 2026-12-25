import { type FormEvent, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { api, type Preview, type ScopeRule } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Card, Empty, ErrorNote, PageHead, Pill, Table, useAction, useLoad } from "../ui";

/** What the scope engine does with a rule's ports: a URL prefix carries its own, and an exclusion without ports covers all of them. */
function ports(r: ScopeRule) {
  if (r.any_port) return "any";
  if (r.ports.length) return r.ports.join(", ");
  if (r.kind === "url_prefix") return "as in the URL";
  return r.action === "exclude" ? "any" : "80, 443";
}

export function ScopePage() {
  const { project, reloadProject } = useOutletContext<ProjectContext>();
  const admin = can(project, "admin");
  const targets = useLoad(() => api.targets(project.id), [project.id]);
  const scope = useLoad(() => api.scope(project.id), [project.id]);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [extra, setExtra] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [rule, setRule] = useState({ action: "include" as "include" | "exclude", kind: "domain", pattern: "", ports: "" });
  const [cidr, setCidr] = useState("");
  const action = useAction();
  const refresh = () => { targets.reload(); scope.reload(); reloadProject(); setPreview(null); };

  const addTarget = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.addTarget(project.id, targetUrl, ""))) { setTargetUrl(""); refresh(); }
  };
  const addRule = async (e: FormEvent) => {
    e.preventDefault();
    const ports = rule.kind === "url_prefix" ? [] : rule.ports.split(",").map((p) => Number(p.trim())).filter((n) => Number.isInteger(n) && n > 0);
    if (await action.run(() => api.addRule(project.id, { action: rule.action, kind: rule.kind, pattern: rule.pattern, ports, any_port: false }))) {
      setRule({ ...rule, pattern: "", ports: "" }); refresh();
    }
  };
  const runPreview = async () => {
    const urls = extra.split(/\s+/).filter(Boolean);
    await action.run(async () => setPreview(await api.preview(project.id, urls)));
  };

  return (
    <div className="page">
      <PageHead title="Targets and scope" lead="The single authority on what may be contacted. Every request, including redirects, is checked against it." />
      <ErrorNote error={action.error} />
      <Card title="Targets">
        <Async state={targets}>
          {(list) => list.length === 0 ? <Empty title="No targets">Add the base URL of the API you are authorised to assess.</Empty> : (
            <Table><thead><tr><th>Base URL</th><th /></tr></thead><tbody>
              {list.map((t) => <tr key={t.id}><td><code>{t.base_url}</code></td><td className="right">{admin && <button className="btn small danger" onClick={async () => { if (await action.run(() => api.deleteTarget(project.id, t.id))) refresh(); }}>Remove</button>}</td></tr>)}
            </tbody></Table>
          )}
        </Async>
        {admin && (
          <form className="inline-form" onSubmit={addTarget}>
            <input required type="url" placeholder="https://api.example.com/" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} aria-label="Target base URL" />
            <button className="btn" disabled={action.pending}>Add target</button>
          </form>
        )}
      </Card>

      <Card title="Scope rules">
        <p className="muted">Nothing outside the include rules is ever contacted. Exclusions always win. Loopback, private, link-local and cloud-metadata addresses are blocked unless a private range is explicitly permitted below.</p>
        <Async state={scope}>
          {(s) => s.rules.length === 0 ? <Empty title="No scope defined">Without an include rule every request is refused.</Empty> : (
            <Table><thead><tr><th>Action</th><th>Kind</th><th>Pattern</th><th>Ports</th><th /></tr></thead><tbody>
              {s.rules.map((r) => (
                <tr key={r.id}><td><Pill value={r.action} tone={r.action === "include" ? "ok" : "bad"} /></td><td>{r.kind}</td><td><code>{r.pattern}</code></td>
                  <td>{ports(r)}</td>
                  <td className="right">{admin && <button className="btn small danger" onClick={async () => { if (await action.run(() => api.deleteRule(project.id, r.id))) refresh(); }}>Remove</button>}</td></tr>
              ))}
            </tbody></Table>
          )}
        </Async>
        {admin && (
          <form className="inline-form" onSubmit={addRule}>
            <select value={rule.action} onChange={(e) => setRule({ ...rule, action: e.target.value as "include" | "exclude" })} aria-label="Action"><option value="include">include</option><option value="exclude">exclude</option></select>
            <select value={rule.kind} onChange={(e) => setRule({ ...rule, kind: e.target.value })} aria-label="Kind">
              <option value="domain">domain</option><option value="wildcard">wildcard (*.example.com)</option><option value="cidr">CIDR</option><option value="url_prefix">URL prefix</option>
            </select>
            <input required placeholder={rule.kind === "url_prefix" ? "https://api.example.com/v1" : rule.kind === "cidr" ? "203.0.113.0/24" : rule.kind === "wildcard" ? "*.example.com" : "api.example.com"} value={rule.pattern} onChange={(e) => setRule({ ...rule, pattern: e.target.value })} aria-label="Pattern" />
            {rule.kind !== "url_prefix" && <input placeholder="ports, e.g. 8443" value={rule.ports} onChange={(e) => setRule({ ...rule, ports: e.target.value })} aria-label="Ports" className="narrow" />}
            <button className="btn" disabled={action.pending}>Add rule</button>
          </form>
        )}
      </Card>

      <Card title="Private lab ranges">
        <p>{project.allow_private_cidrs.length ? project.allow_private_cidrs.map((c) => <code key={c} className="chip">{c}</code>) : <span className="muted">None. Private and loopback addresses are blocked.</span>}</p>
        {can(project, "owner") && (
          <form className="inline-form" onSubmit={async (e) => { e.preventDefault(); if (await action.run(() => api.allowPrivate(project.id, cidr))) { setCidr(""); refresh(); } }}>
            <input required placeholder="10.20.0.0/24" value={cidr} onChange={(e) => setCidr(e.target.value)} aria-label="Private CIDR" />
            <button className="btn">Permit range</button>
            <small className="muted">Owner only. Use for isolated labs you control.</small>
          </form>
        )}
      </Card>

      <Card title="Scope preview" actions={<button className="btn primary small" onClick={runPreview} disabled={action.pending}>Preview</button>}>
        <p className="muted">Shows what a scan would be allowed to contact. Nothing is sent.</p>
        <textarea rows={2} placeholder="Optional: extra URLs to evaluate, one per line" value={extra} onChange={(e) => setExtra(e.target.value)} aria-label="Extra URLs" />
        {preview && (
          <>
            <p>{preview.ready ? <Pill value="ready to scan" tone="ok" /> : <Pill value="not ready" tone="warn" />}{" "}
              {!preview.authorization_acknowledged && <span>Authorisation has not been recorded. </span>}
              <span className="muted">Always blocked: {preview.always_blocked}.</span></p>
            <Table><thead><tr><th>URL</th><th>Decision</th><th>Reason</th></tr></thead><tbody>
              {preview.targets.map((t, i) => <tr key={i}><td><code>{t.url}</code></td><td><Pill value={t.allowed ? "allowed" : "blocked"} tone={t.allowed ? "ok" : "bad"} /></td><td>{t.reason.replace(/_/g, " ")} {!t.allowed && t.detail}</td></tr>)}
            </tbody></Table>
          </>
        )}
      </Card>
    </div>
  );
}
