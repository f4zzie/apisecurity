import { Component, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Link, NavLink, Navigate, Outlet, Route, Routes, useLocation, useMatch, useNavigate, useOutletContext } from "react-router-dom";
import { api, loadToken, type Meta, type Project, setToken, setUnauthorizedHandler } from "./api";
import { Async, Empty, Icon, useLoad } from "./ui";
import { AiControl } from "./pages/AiControl";
import { Analyst } from "./pages/Analyst";
import { Changes } from "./pages/Changes";
import { Coverage } from "./pages/Coverage";
import { EndpointDetail } from "./pages/EndpointDetail";
import { Endpoints } from "./pages/Endpoints";
import { Integrations } from "./pages/Integrations";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Projects } from "./pages/Projects";
import { Research } from "./pages/Research";
import { ResearchEntry } from "./pages/ResearchEntry";
import { ScanDetail } from "./pages/ScanDetail";
import { Scans } from "./pages/Scans";
import { ScopePage } from "./pages/Scope";
import { StructurePage } from "./pages/Structure";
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
        <Route path="research" element={<Research />} />
        <Route path="research/:entryId" element={<ResearchEntry />} />
        <Route path="ai" element={<AiControl />} />
        <Route path="integrations" element={<Integrations />} />
        <Route path="users" element={<Users />} />
        <Route path="p/:projectId" element={<ProjectFrame />}>
          <Route index element={<Overview />} />
          <Route path="scope" element={<ScopePage />} />
          <Route path="scans" element={<Scans />} />
          <Route path="scans/:scanId" element={<ScanDetail />} />
          <Route path="endpoints" element={<Endpoints />} />
          <Route path="endpoints/:endpointId" element={<EndpointDetail />} />
          <Route path="structure" element={<StructurePage />} />
          <Route path="changes" element={<Changes />} />
          <Route path="coverage" element={<Coverage />} />
          <Route path="analyst" element={<Analyst />} />
          <Route path="team" element={<Team />} />
          <Route path="*" element={<NotFound />} />
        </Route>
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

/** One page that cannot be drawn must not take the navigation, or the notice above it, down with it. */
class PageBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return <div className="page"><div className="state error" role="alert"><strong>This page could not be shown.</strong> Nothing was changed. <button className="btn small" onClick={() => this.setState({ failed: false })}>Try again</button></div></div>;
  }
}

const NotFound = () => <div className="page"><Empty title="Page not found"><Link to="/">Go to projects</Link></Empty></div>;

type LoadedProject = { requested: string; project: Project };
type ProjectState = ReturnType<typeof useLoad<LoadedProject | null>>;
export type ShellContext = { meta: Meta; projectState: ProjectState };
export type ProjectContext = { meta: Meta; project: Project; reloadProject: () => void };

const PROJECT_NAV: [string, string, string][] = [
  ["", "overview", "Overview"], ["endpoints", "endpoints", "Endpoints"], ["structure", "structure", "Structure"], ["changes", "changes", "Changes"],
  ["coverage", "coverage", "Coverage map"], ["scans", "scans", "Scans"], ["scope", "scope", "Targets & scope"], ["analyst", "analyst", "Analyst"], ["team", "team", "Team & audit"],
];
const THEME_KEY = "apisec.theme";
const storedTheme = () => { try { return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark"; } catch { return "dark"; } };
document.documentElement.dataset.theme = storedTheme(); // before the first paint, sign-in included

function Shell({ onSignOut }: { onSignOut: () => void }) {
  const meta = useLoad(() => api.meta(), []);
  const projectId = useMatch("/p/:projectId/*")?.params.projectId ?? "";
  const projectState = useLoad<LoadedProject | null>(
    async () => (projectId ? { requested: projectId, project: await api.project(projectId) } : null), [projectId]);
  const [open, setOpen] = useState(false);
  const [theme, setTheme] = useState(storedTheme);
  const { pathname } = useLocation();
  const toggle = useRef<HTMLButtonElement>(null);
  const sidebar = useRef<HTMLElement>(null);
  const main = useRef<HTMLElement>(null);
  const visited = useRef(pathname);
  useEffect(() => {
    setOpen(false);
    if (visited.current === pathname) return;
    visited.current = pathname;
    // The link that was followed may be gone with its page: carry on from the content, not from the top.
    if (document.activeElement === document.body || sidebar.current?.contains(document.activeElement)) main.current?.focus();
  }, [pathname]);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* storage unavailable: applies to this page only */ }
  }, [theme]);
  useEffect(() => {
    if (!open) return;
    sidebar.current?.querySelector("a")?.focus();
    const close = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); toggle.current?.focus(); } };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [open]);
  const project = projectState.data?.requested === projectId ? projectState.data.project : null;
  return (
    <Async state={meta}>
      {(m) => (
        <div className={`shell ${open ? "open" : ""}`}>
          <a className="skip" href="#content">Skip to content</a>
          <div className="topbar">
            <Link to="/" className="brand">APIsec</Link>
            <button ref={toggle} className="btn icon-only" aria-label={open ? "Close menu" : "Open menu"} aria-expanded={open} aria-controls="sidebar" onClick={() => setOpen(!open)}><Icon name={open ? "close" : "menu"} /></button>
          </div>
          <button className="scrim" tabIndex={-1} aria-hidden="true" onClick={() => setOpen(false)} />
          <aside className="sidebar" id="sidebar" ref={sidebar}>
            <Link to="/" className="brand">APIsec</Link>
            {projectId && (
              <nav aria-label="Project">
                <div className="nav-title">Project<strong>{project?.name ?? "…"}</strong>{project?.role && `You are ${project.role}`}</div>
                {PROJECT_NAV.map(([path, icon, label]) => <NavLink key={label} to={`/p/${projectId}${path && `/${path}`}`} end={!path}><Icon name={icon} />{label}</NavLink>)}
              </nav>
            )}
            <nav aria-label="Main">
              {projectId && <div className="nav-title">Workspace</div>}
              <NavLink to="/" end><Icon name="projects" />Projects</NavLink>
              <NavLink to="/research"><Icon name="research" />Research</NavLink>
              {m.user.is_superuser && <NavLink to="/ai"><Icon name="ai" />AI models</NavLink>}
              <NavLink to="/integrations"><Icon name="integrations" />Integrations</NavLink>
              {m.user.is_superuser && <NavLink to="/users"><Icon name="users" />Users</NavLink>}
            </nav>
            <div className="sidebar-foot">
              <div className="who" title={m.user.email}>{m.user.email}</div>
              <div className="actions">
                <button className="btn small" onClick={onSignOut}>Sign out</button>
                <button className="btn small" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Light" : "Dark"} theme</button>
              </div>
              <div className="muted">Version {m.version}</div>
            </div>
          </aside>
          <main className="main" id="content" tabIndex={-1} ref={main} inert={open}>
            <div className="mode-banner" role="note">
              <strong>{m.security_testing.statement}</strong>
              <span>APIsec discovers and validates API endpoints. It does not test them for vulnerabilities.</span>
            </div>
            <PageBoundary key={pathname}><Outlet context={{ meta: m, projectState } satisfies ShellContext} /></PageBoundary>
          </main>
        </div>
      )}
    </Async>
  );
}

function ProjectFrame() {
  const { meta, projectState } = useOutletContext<ShellContext>();
  const projectId = useMatch("/p/:projectId/*")?.params.projectId ?? "";
  // Data loaded for another project never stands in for this one, not even while this one is loading or has failed.
  const project = projectState.data?.requested === projectId ? projectState.data.project : null;
  if (!project) return <div className="page"><Async state={{ ...projectState, data: null, loading: !projectState.error }}>{() => null}</Async></div>;
  // Keyed by project, so filters, drafts and results start afresh too.
  return <Outlet key={project.id} context={{ meta, project, reloadProject: projectState.reload } satisfies ProjectContext} />;
}

export const ROLE_RANK: Record<string, number> = { viewer: 1, analyst: 2, admin: 3, owner: 4 };
export const can = (project: Project, minimum: keyof typeof ROLE_RANK) => (ROLE_RANK[project.role ?? ""] ?? 0) >= ROLE_RANK[minimum];
