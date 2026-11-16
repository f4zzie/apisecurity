import { useState } from "react";
import { api } from "../api";
import { Async, Card, Pill, useLoad } from "../ui";

export function Integrations() {
  const [verify, setVerify] = useState(false);
  const tools = useLoad(() => api.tools(verify), [verify]);
  return (
    <div className="page">
      <div className="page-head">
        <h1>Integrations</h1>
        <button className="btn" onClick={() => (verify ? tools.reload() : setVerify(true))} disabled={tools.loading}>{tools.loading && verify ? "Checking…" : "Check installed tools"}</button>
      </div>
      <Async state={tools}>
        {(t) => (
          <>
            <Card title="Adapters">
              <p className="muted">Optional tools that are not installed are skipped and reported; they never fail a scan. {!t.verified && "Press “Check installed tools” to detect what the worker host has."}</p>
              <table><thead><tr><th>Adapter</th><th>Type</th><th>Stage</th><th>Contacts</th><th>Scope enforcement</th><th>Pinned</th>{t.verified && <><th>Installed</th><th>Detected</th></>}</tr></thead>
                <tbody>{t.adapters.map((a) => (
                  <tr key={a.name}>
                    <td><strong>{a.name}</strong><div className="muted small">{a.title}</div></td><td>{a.kind}</td><td>{a.capabilities.stage.replace(/_/g, " ")}</td>
                    <td>{a.capabilities.network.replace(/_/g, " ")}</td>
                    <td>{a.capabilities.scope_enforcement.replace(/_/g, " ")}{a.capabilities.requires_explicit_enable && <div className="muted small">must be enabled explicitly</div>}</td>
                    <td><code>{(a.pinned_version ?? "—").slice(0, 14)}</code></td>
                    {t.verified && <><td><Pill value={a.available ? "installed" : "missing"} tone={a.available ? "ok" : "muted"} /></td><td className="wrap">{a.available ? (a.version ?? "").slice(0, 14) : a.reason}</td></>}
                  </tr>
                ))}</tbody></table>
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
