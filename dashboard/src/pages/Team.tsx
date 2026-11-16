import { type FormEvent, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { api } from "../api";
import { can, type ProjectContext } from "../App";
import { Async, Card, Empty, ErrorNote, Pager, Pill, fmtTime, useAction, useLoad } from "../ui";

export function Team() {
  const { project } = useOutletContext<ProjectContext>();
  const admin = can(project, "admin");
  const members = useLoad(() => api.members(project.id), [project.id]);
  const [offset, setOffset] = useState(0);
  const audit = useLoad(() => (admin ? api.audit(project.id, 25, offset) : Promise.resolve(null)), [project.id, offset, admin]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("viewer");
  const action = useAction();
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.setMember(project.id, email, role))) { setEmail(""); members.reload(); }
  };
  return (
    <div className="page">
      <Card title="Members">
        <p className="muted">Viewer: read. Analyst: run scans, import, report. Admin: targets, scope, members. Owner: private ranges, delete.</p>
        <Async state={members}>
          {(list) => list.length === 0 ? <Empty title="No members">Administrators can access every project.</Empty> : (
            <table><thead><tr><th>E-mail</th><th>Role</th><th /></tr></thead><tbody>
              {list.map((m) => <tr key={m.user_id}><td>{m.email}</td><td><Pill value={m.role} tone="" /></td><td className="right">{admin && <button className="btn small danger" onClick={async () => { if (await action.run(() => api.removeMember(project.id, m.user_id))) members.reload(); }}>Remove</button>}</td></tr>)}
            </tbody></table>
          )}
        </Async>
        {admin && (
          <form className="inline-form" onSubmit={add}>
            <input type="email" required placeholder="user@example.com" value={email} onChange={(e) => setEmail(e.target.value)} aria-label="Member e-mail" />
            <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role"><option>viewer</option><option>analyst</option><option>admin</option><option>owner</option></select>
            <button className="btn" disabled={action.pending}>Add or change</button>
          </form>
        )}
        <ErrorNote error={action.error} />
      </Card>
      {admin && (
        <Card title="Audit log">
          <Async state={audit}>
            {(a) => !a || a.items.length === 0 ? <Empty title="No audit events" /> : (
              <>
                <table><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead><tbody>
                  {a.items.map((e) => <tr key={e.id}><td>{fmtTime(e.at)}</td><td>{e.actor}</td><td><code>{e.action}</code></td><td className="wrap muted small">{JSON.stringify(e.detail)}</td></tr>)}
                </tbody></table>
                <Pager total={a.total} limit={a.limit} offset={a.offset} onChange={setOffset} />
              </>
            )}
          </Async>
        </Card>
      )}
    </div>
  );
}
