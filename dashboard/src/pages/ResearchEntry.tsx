import { useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { api } from "../api";
import type { ShellContext } from "../App";
import { Async, Card, ErrorNote, PageHead, Pill, Table, fmtDay, fmtTime, useAction, useLoad } from "../ui";

/** Imported text is untrusted: only http(s) addresses become links, everything else stays text. */
export function SafeLink({ url }: { url: string }) {
  return /^https?:\/\//i.test(url) ? <a href={url} target="_blank" rel="noreferrer noopener">{url}</a> : <span>{url}</span>;
}

export function ResearchEntry() {
  const { meta } = useOutletContext<ShellContext>();
  const { entryId = "" } = useParams();
  const entry = useLoad(() => api.knowledgeEntry(entryId), [entryId]);
  const action = useAction();
  const [note, setNote] = useState("");
  const extract = () => action.run(async () => {
    const r = await api.extractResearch(entryId);
    setNote(r.review ? `${r.model} made a suggestion. It waits for review under Research, Suggestions.` : `No suggestion was produced. ${r.attempts.map((a) => `${a.provider}: ${a.error || a.status}`).join(" ")}`);
  });
  const block = (title: string, text: string, model?: string) => text && <><h3>{title}</h3>{model && <p className="small"><Pill value="written by a model" tone="warn" /> {model}. A person accepted it; the source does not say it.</p>}<p className="prose">{text}</p></>;
  return (
    <div className="page">
      <Link to="/research" className="crumb">Back to research</Link>
      <Async state={entry}>
        {(k) => (
          <>
            <PageHead title={k.title} lead={[...k.cve_ids, ...k.ghsa_ids].join(", ")}>
              {meta.user.is_superuser && <button className="btn" onClick={extract} disabled={action.pending}>{action.pending ? "Working…" : "Structure with AI"}</button>}
            </PageHead>
            {note && <div className="state" role="status">{note}</div>}
            <ErrorNote error={action.error} />
            <div className="state warn">Published research. APIsec has not tested whether any of your targets are affected.</div>
            <div className="entry">
              <Card>
                {block("Summary", k.summary)}{block("Root cause", k.root_cause, k.model_written.root_cause)}{block("Preconditions", k.preconditions, k.model_written.preconditions)}{block("Impact", k.impact, k.model_written.impact)}
                {block("Remediation", k.remediation || "The source gives none.", k.model_written.remediation)}
                {k.affected_versions.length > 0 && <><h3>Affected versions</h3><ul className="plain">{k.affected_versions.map((v, i) => <li key={i} className="wrap">{[v.package, v.range].filter(Boolean).join(" ")}{v.first_patched && `, fixed in ${v.first_patched}`}</li>)}</ul></>}
              </Card>
              <Card title="Classification">
                <dl className="kv">
                  <dt>Published severity</dt><dd>{k.severity || "unknown"}</dd><dt>Weakness</dt><dd>{k.cwe_ids.map((c) => <div key={c}><Link to={`/research?cwe=${c}`}>{c}</Link></div>)}{!k.cwe_ids.length && "—"}</dd>
                  <dt>OWASP API</dt><dd>{k.owasp.map((o) => <div key={o}><Link to={`/research?owasp=${encodeURIComponent(o)}`}>{o}</Link></div>)}{!k.owasp.length && "no mapping"}</dd>
                  <dt>Technologies</dt><dd>{k.technologies.join(", ") || "—"}</dd><dt>Published</dt><dd>{fmtDay(k.published_at)}</dd>
                </dl>
              </Card>
            </div>
            <Card title="Sources">
              <Table><thead><tr><th>Source</th><th>Original</th><th>Licence</th><th>Fetched</th></tr></thead>
                <tbody>{k.attribution.map((a, i) => <tr key={i}><td>{a.source_name}</td><td className="wrap">{a.url ? <SafeLink url={a.url} /> : a.external_id}</td><td className="wrap">{[a.license, a.attribution].filter(Boolean).join(", ") || "—"}</td><td>{fmtTime(a.fetched_at)}</td></tr>)}</tbody></Table>
              {k.references.length > 0 && <><h3>References</h3><ul className="plain wrap">{k.references.map((r, i) => <li key={i}><SafeLink url={r.url} /> <span className="muted">{r.kind}</span></li>)}</ul></>}
            </Card>
          </>
        )}
      </Async>
    </div>
  );
}
