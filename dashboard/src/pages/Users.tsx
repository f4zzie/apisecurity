import { type FormEvent, useState } from "react";
import { api } from "../api";
import { Async, Card, ErrorNote, Pill, useAction, useLoad } from "../ui";

export function Users() {
  const users = useLoad(() => api.users(), []);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [superuser, setSuperuser] = useState(false);
  const action = useAction();
  const create = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.createUser({ email, password, superuser }))) { setEmail(""); setPassword(""); users.reload(); }
  };
  return (
    <div className="page">
      <div className="page-head"><h1>Users</h1></div>
      <Card title="Create user">
        <form className="form" onSubmit={create}>
          <label>E-mail<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          <label>Initial password<input type="password" required minLength={12} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /><small>at least 12 characters</small></label>
          <label className="check"><input type="checkbox" checked={superuser} onChange={(e) => setSuperuser(e.target.checked)} /> Administrator (all projects)</label>
          <ErrorNote error={action.error} />
          <div><button className="btn primary" disabled={action.pending}>Create user</button></div>
        </form>
      </Card>
      <Card title="Accounts">
        <Async state={users}>
          {(list) => (
            <table><thead><tr><th>E-mail</th><th>Status</th><th>Type</th></tr></thead><tbody>
              {list.map((u) => <tr key={u.id}><td>{u.email}</td><td><Pill value={u.is_active ? "active" : "disabled"} tone={u.is_active ? "ok" : "muted"} /></td><td>{u.is_superuser ? "administrator" : "user"}</td></tr>)}
            </tbody></table>
          )}
        </Async>
      </Card>
    </div>
  );
}
