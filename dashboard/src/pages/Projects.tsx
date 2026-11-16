import { type FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { Async, Card, Empty, ErrorNote, Pill, useAction, useLoad } from "../ui";

export function Projects() {
  const projects = useLoad(() => api.projects(), []);
  const [open, setOpen] = useState(false);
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
  return (
    <div className="page">
      <div className="page-head">
        <h1>Projects</h1>
        <button className="btn primary" onClick={() => setOpen(!open)}>{open ? "Close" : "New project"}</button>
      </div>
      {open && (
        <Card title="New project">
          <form className="form" onSubmit={create}>
            <label>Name<input required maxLength={200} value={name} onChange={(e) => { setName(e.target.value); if (!slug || slug === autoSlug(name)) setSlug(autoSlug(e.target.value)); }} /></label>
            <label>Identifier<input required pattern="[a-z0-9][a-z0-9-]*" value={slug} onChange={(e) => setSlug(e.target.value)} /><small>lower-case letters, digits and dashes</small></label>
            <label className="wide">Description<input value={description} onChange={(e) => setDescription(e.target.value)} /></label>
            <ErrorNote error={action.error} />
            <div><button className="btn primary" disabled={action.pending}>Create project</button></div>
          </form>
        </Card>
      )}
      <Async state={projects}>
        {(list) => list.length === 0 ? (
          <Empty title="No projects yet">Create a project, define its scope, and record your authorisation before scanning.</Empty>
        ) : (
          <div className="grid">
            {list.map((p) => (
              <Link key={p.id} to={`/p/${p.id}`} className="card tile-link">
                <div className="card-body">
                  <h2>{p.name}</h2>
                  <div className="muted">{p.slug} {p.role && <Pill value={p.role} tone="" />}</div>
                  <p>{p.description || <span className="muted">No description</span>}</p>
                  <div className="meta-row">
                    <span>{p.counts.endpoints} endpoints</span><span>{p.counts.scans} scans</span><span>{p.counts.targets} targets</span>
                  </div>
                  {p.authorization_acknowledged ? <Pill value="authorisation recorded" tone="ok" /> : <Pill value="authorisation missing" tone="warn" />}
                </div>
              </Link>
            ))}
          </div>
        )}
      </Async>
    </div>
  );
}
