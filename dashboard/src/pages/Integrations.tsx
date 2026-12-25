import { useState } from "react";
import { api } from "../api";
import { Async, Card, PageHead, Pill, Table, useLoad } from "../ui";

const Version = ({ value }: { value: string }) => <code title={value.length > 14 ? value : undefined}>{value.length > 14 ? `${value.slice(0, 13)}…` : value || "—"}</code>;

export function Integrations() {
  const [verify, setVerify] = useState(false);
  const tools = useLoad(() => api.tools(verify), [verify]);
  return (
    <div className="page">
      <PageHead title="Integrations" lead="Discovery tools APIsec can run, and how each is kept inside the scope.">
        <button className="btn" onClick={() => (verify ? tools.reload() : setVerify(true))} disabled={tools.loading}>{tools.loading && verify ? "Checking…" : "Check installed tools"}</button>
      </PageHead>
      <Async state={tools}>
        {(t) => (
          <>
            <Card title="Adapters">
              <p className="muted">Optional tools that are not installed are skipped and reported; they never fail a scan. {!t.verified && "“Check installed tools” detects what the worker host has."}</p>
              <Table className={t.verified ? "wide" : undefined}><thead><tr><th>Adapter</th><th>Type</th><th>Stage</th><th>Contacts</th><th>Scope enforcement</th><th>Pinned</th>{t.verified && <><th>Installed</th><th>Detected</th></>}</tr></thead>
                <tbody>{t.adapters.map((a) => (
                  <tr key={a.name}>
                    <td><strong>{a.name}</strong><div className="muted small">{a.title}</div></td><td>{a.kind}</td><td>{a.capabilities.stage.replace(/_/g, " ")}</td>
                    <td>{a.capabilities.network.replace(/_/g, " ")}</td>
                    <td>{a.capabilities.scope_enforcement.replace(/_/g, " ")}{a.capabilities.requires_explicit_enable && <div className="muted small">must be enabled explicitly</div>}</td>
                    <td><Version value={a.pinned_version ?? ""} /></td>
                    {t.verified && <><td><Pill value={a.available ? "installed" : "missing"} tone={a.available ? "ok" : "muted"} /></td><td className="wrap">{a.available ? <Version value={a.version ?? ""} /> : a.reason}</td></>}
                  </tr>
                ))}</tbody></Table>
            </Card>
            <Card title="Not available by design">
              <p><strong>Excluded by policy:</strong> {t.excluded_by_policy.join(", ")}. These tools are never installed, invoked or substituted.</p>
              <p><strong>Deferred:</strong> {t.deferred.join(", ")}. Testing and source-scanning tools are not registered because security testing and findings are not implemented.</p>
            </Card>
          </>
        )}
      </Async>
    </div>
  );
}
