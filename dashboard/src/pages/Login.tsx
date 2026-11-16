import { type FormEvent, useState } from "react";
import { api, setToken } from "../api";
import { ErrorNote, useAction } from "../ui";

export function Login({ onLogin }: { onLogin: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const action = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await action.run(async () => setToken((await api.login(email, password)).token));
    if (ok) onLogin();
  };
  return (
    <div className="login">
      <form className="card login-card" onSubmit={submit}>
        <div className="brand">APIsec<span>reconnaissance</span></div>
        <p className="muted">Sign in to manage projects, scope and reconnaissance scans.</p>
        <label>E-mail<input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Password<input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <ErrorNote error={action.error} />
        <button className="btn primary" disabled={action.pending}>{action.pending ? "Signing in…" : "Sign in"}</button>
        <p className="muted small">Use only against systems you are authorised to test.</p>
      </form>
    </div>
  );
}
