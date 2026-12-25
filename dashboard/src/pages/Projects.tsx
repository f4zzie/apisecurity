import { type FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { Async, Card, Empty, ErrorNote, PageHead, Pill, fmtNum, useAction, useLoad } from "../ui";

export function Projects() {
  const projects = useLoad(() => api.projects(), []);
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [description, setDescription] = useState("");
  const action = useAction();
  const navigate = useNavigate();
  const create = async (e: FormEvent) => {
    e.preventDefault();
    let id = "";
    if (await action.run(async () => { id = (await api.createProject({ name, slug, description })).id; })) navigate(`/p/${id}/scope`);
  };
  const autoSlug = (v: string) => v.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  const match = (v: string) => v.toLowerCase().includes(filter.trim().toLowerCase());
  return (
    <div className="page">
      <PageHead title="Projects" lead="Each project has its own scope, inventory, scans and members. Nothing is shared between them.">
        <button className="btn primary" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Close" : "New project"}</button>
      </PageHead>
      {open && (
        <Card title="New project">
          <form className="form" onSubmit={create}>
            <label>Name<input required maxLength={200} value={name} onChange={(e) => { setName(e.target.value); if (!slug || slug === autoSlug(name)) setSlug(autoSlug(e.target.value)); }} /></label>
            <label>Identifier<input required pattern="[a-z0-9][a-z0-9\-]*" value={slug} onChange={(e) => setSlug(e.target.value)} /><small>lower-case letters, digits and dashes</small></label>
            <label className="wide">Description<input value={description} onChange={(e) => setDescription(e.target.value)} /></label>
            <ErrorNote error={action.error} />
            <div><button className="btn primary" disabled={action.pending}>Create project</button></div>
          </form>
        </Card>
      )}
      <Async state={projects}>
        {(list) => list.length === 0 ? (
          <Card><Empty title="No projects yet">Create a project, define its scope, and record your authorisation before scanning.</Empty></Card>
        ) : (
          <>
            {list.length > 6 && <input type="search" placeholder="Filter projects" aria-label="Filter projects" value={filter} onChange={(e) => setFilter(e.target.value)} />}
            <section className="card list" aria-label="Projects">
              {list.filter((p) => match(p.name) || match(p.slug)).map((p) => (
                <Link key={p.id} to={`/p/${p.id}`} className="project-row">
                  <div>
                    <h2>{p.name}</h2>
                    <div className="muted small wrap">{p.description || p.slug}</div>
                    {p.role && <div className="muted small">You are {p.role}</div>}
                  </div>
                  <div className="fig"><b>{fmtNum(p.counts.endpoints)}</b><span>endpoints</span></div>
                  <div className="fig"><b>{fmtNum(p.counts.scans)}</b><span>scans</span></div>
                  <div className="fig"><b>{fmtNum(p.counts.targets)}</b><span>targets</span></div>
                  <div>{p.authorization_acknowledged ? <Pill value="authorisation recorded" tone="ok" /> : <Pill value="authorisation missing" tone="warn" />}</div>
                </Link>
              ))}
            </section>
          </>
        )}
      </Async>
    </div>
  );
}
