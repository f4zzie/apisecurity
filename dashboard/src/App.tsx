import { useCallback, useEffect, useState } from "react";
import { NavLink, Navigate, Outlet, Route, Routes, useNavigate, useParams } from "react-router-dom";
import { api, loadToken, type Meta, type Project, setToken, setUnauthorizedHandler } from "./api";
import { Async, useLoad } from "./ui";
import { Login } from "./pages/Login";
import { Projects } from "./pages/Projects";
import { Overview } from "./pages/Overview";
import { ScopePage } from "./pages/Scope";
import { Scans } from "./pages/Scans";
import { ScanDetail } from "./pages/ScanDetail";
import { Endpoints } from "./pages/Endpoints";
import { EndpointDetail } from "./pages/EndpointDetail";
import { Integrations } from "./pages/Integrations";
import { Team } from "./pages/Team";
import { Users } from "./pages/Users";

export function App() {
  const [authed, setAuthed] = useState(() => loadToken() !== null);
  const navigate = useNavigate();
  useEffect(() => {
    setUnauthorizedHandler(() => { setAuthed(false); navigate("/login", { replace: true }); });
  }, [navigate]);
  const signOut = useCallback(async () => {
    try { await api.logout(); } catch { /* token may already be invalid */ }
    setToken(null);
    setAuthed(false);
    navigate("/login", { replace: true });
  }, [navigate]);

  return (
    <Routes>
      <Route path="/login" element={authed ? <Navigate to="/" replace /> : <Login onLogin={() => setAuthed(true)} />} />
      <Route element={authed ? <Shell onSignOut={signOut} /> : <Navigate to="/login" replace />}>
        <Route index element={<Projects />} />
        <Route path="integrations" element={<Integrations />} />
        <Route path="users" element={<Users />} />
        <Route path="p/:projectId" element={<ProjectFrame />}>
          <Route index element={<Overview />} />
          <Route path="scope" element={<ScopePage />} />
          <Route path="scans" element={<Scans />} />
          <Route path="scans/:scanId" element={<ScanDetail />} />
          <Route path="endpoints" element={<Endpoints />} />
          <Route path="endpoints/:endpointId" element={<EndpointDetail />} />
          <Route path="team" element={<Team />} />
        </Route>
        <Route path="*" element={<div className="state empty"><strong>Page not found</strong></div>} />
      </Route>
    </Routes>
  );
}

export type ShellContext = { meta: Meta };
export type ProjectContext = { meta: Meta; project: Project; reloadProject: () => void };

function Shell({ onSignOut }: { onSignOut: () => void }) {
  const meta = useLoad(() => api.meta(), []);
  return (
    <Async state={meta}>
      {(m) => (
        <div className="shell">
          <aside className="sidebar">
            <div className="brand">APIsec<span>reconnaissance</span></div>
            <nav aria-label="Main">
              <NavLink to="/" end>Projects</NavLink>
              <NavLink to="/integrations">Integrations</NavLink>
              {m.user.is_superuser && <NavLink to="/users">Users</NavLink>}
            </nav>
            <div className="sidebar-foot">
              <div className="who" title={m.user.email}>{m.user.email}</div>
              <button className="btn small" onClick={onSignOut}>Sign out</button>
              <div className="muted">v{m.version}</div>
            </div>
          </aside>
          <div className="main">
            <div className="mode-banner" role="note">
              <strong>{m.security_testing.statement}</strong>{" "}
              APIsec currently discovers and validates API endpoints. It does not test them for vulnerabilities.
            </div>
            <Outlet context={{ meta: m } satisfies ShellContext} />
          </div>
        </div>
      )}
    </Async>
  );
}

function ProjectFrame() {
  const { projectId = "" } = useParams();
  const meta = useLoad(() => api.meta(), []);
  const project = useLoad(() => api.project(projectId), [projectId]);
  const base = `/p/${projectId}`;
  return (
    <Async state={meta}>
      {(m) => (
        <Async state={project}>
          {(p) => (
            <>
              <div className="project-head">
                <div>
                  <NavLink to="/" className="crumb">Projects</NavLink> / <strong>{p.name}</strong>{" "}
                  {p.role && <span className="pill">{p.role}</span>}
                </div>
                <nav className="tabs" aria-label="Project">
                  <NavLink to={base} end>Overview</NavLink>
                  <NavLink to={`${base}/scope`}>Targets &amp; scope</NavLink>
                  <NavLink to={`${base}/scans`}>Scans</NavLink>
                  <NavLink to={`${base}/endpoints`}>Endpoints</NavLink>
                  <NavLink to={`${base}/team`}>Team &amp; audit</NavLink>
                </nav>
              </div>
              <Outlet context={{ meta: m, project: p, reloadProject: project.reload } satisfies ProjectContext} />
            </>
          )}
        </Async>
      )}
    </Async>
  );
}

export const ROLE_RANK: Record<string, number> = { viewer: 1, analyst: 2, admin: 3, owner: 4 };
export const can = (project: Project, minimum: keyof typeof ROLE_RANK) => (ROLE_RANK[project.role ?? ""] ?? 0) >= ROLE_RANK[minimum];
