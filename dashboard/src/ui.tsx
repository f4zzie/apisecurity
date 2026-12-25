import { type CSSProperties, Fragment, type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, type AuthClass, type EndpointBrief } from "./api";

export const toApiError = (e: unknown) => (e instanceof ApiError ? e : new ApiError(0, "error", String(e)));

/** Load data from the API with explicit loading / error / empty handling and optional polling. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[], pollMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const latest = useRef(0);
  const busy = useRef(false);
  const reload = useCallback(async () => {
    const mine = ++latest.current; // a slow answer to an old question must not replace a newer one
    busy.current = true;
    try {
      const value = await fnRef.current();
      if (mine !== latest.current) return;
      setData(value);
      setError(null);
    } catch (e) {
      if (mine === latest.current) setError(toApiError(e));
    } finally {
      if (mine === latest.current) { busy.current = false; setLoading(false); }
    }
  }, []);
  useEffect(() => {
    setLoading(true);
    void reload();
    if (!pollMs) return;
    // A tick never overtakes a request that is still running, or a slow API would never get to answer.
    const t = setInterval(() => { if (!busy.current) void reload(); }, pollMs);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, pollMs, reload]);
  return { data, error, loading, reload };
}

export function Async<T>({ state, children, empty }: {
  state: { data: T | null; error: ApiError | null; loading: boolean; reload: () => void };
  children: (data: T) => ReactNode; empty?: (data: T) => boolean;
}) {
  if (state.loading && state.data === null) return <div className="loading" role="status"><span className="sr">Loading…</span><i /><i /><i /></div>;
  if (state.error && state.data === null)
    return (
      <div className="state error" role="alert">
        <strong>Could not load this.</strong> {state.error.message}{" "}
        <button className="btn small" onClick={() => state.reload()}>Retry</button>
      </div>
    );
  if (state.data === null) return null;
  if (empty?.(state.data)) return null;
  // A failed refresh keeps the last good data on screen and says that it is stale.
  return <>{state.error && <div className="state warn" role="status">Showing earlier data: {state.error.message}</div>}{children(state.data)}</>;
}

export function ErrorNote({ error }: { error: ApiError | null }) {
  if (!error) return null;
  const errors = (error.details?.errors as { path: string; error: string }[] | undefined) ?? [];
  return (
    <div className="state error" role="alert">
      {error.message}
      {errors.length > 0 && <ul>{errors.map((e, i) => <li key={i}><code>{e.path}</code>: {e.error}</li>)}</ul>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="state empty"><strong>{title}</strong>{children && <div>{children}</div>}</div>;
}

const TONE: Record<string, string> = {
  completed: "ok", live: "ok", validated: "ok", ok: "ok", included: "ok", accepted: "ok",
  invalid_output: "bad", suggestion: "info", rejected: "muted",
  running: "info", queued: "info", planned: "info", cancelling: "warn", auth_required: "info",
  failed: "bad", timeout: "bad", error: "bad",
  cancelled: "muted", unavailable: "muted", skipped: "muted", unvalidated: "muted", not_found: "muted", pending: "muted",
  wildcard_suspected: "warn", method_not_allowed: "warn", guessed: "warn", blocked_by_scope: "warn",
};
export function Pill({ value, tone }: { value: string; tone?: string }) {
  return <span className={`pill ${tone ?? TONE[value] ?? ""}`}>{value.replace(/_/g, " ")}</span>;
}

export function Card({ title, actions, children, className = "" }: { title?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && <header><h2>{title}</h2><div className="actions">{actions}</div></header>}
      <div className="card-body">{children}</div>
    </section>
  );
}

/** A data table. On a narrow screen every row becomes a block of labelled values, so each cell learns the name of its column. */
export function Table({ className, children }: { className?: string; children: ReactNode }) {
  const ref = useRef<HTMLTableElement>(null);
  useLayoutEffect(() => {
    const table = ref.current;
    if (!table) return;
    const labels = [...table.querySelectorAll("thead th")].map((h) => h.textContent ?? "");
    // Roles are spelled out because browsers may drop table semantics once the rows are laid out as blocks.
    for (const part of table.querySelectorAll("thead, tbody")) part.setAttribute("role", "rowgroup");
    for (const row of table.rows) {
      row.setAttribute("role", "row");
      [...row.cells].forEach((c, i) => { c.setAttribute("role", c.tagName === "TH" ? "columnheader" : "cell"); if (c.tagName === "TD") c.dataset.label = labels[i] ?? ""; });
    }
  });
  return <table ref={ref} role="table" className={className}>{children}</table>;
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return <div className="stat"><span className="label">{label}</span><b>{value}</b>{hint && <span className="hint">{hint}</span>}</div>;
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit) return <div className="pager"><span>{total} item{total === 1 ? "" : "s"}</span></div>;
  return (
    <div className="pager">
      <span>{offset + 1}–{Math.min(offset + limit, total)} of {total}</span>
      <button className="btn small" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
      <button className="btn small" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
    </div>
  );
}

export function Bars({ data, total }: { data: Record<string, number>; total?: number }) {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
  const max = total ?? Math.max(1, ...entries.map(([, v]) => v));
  if (!entries.length) return <div className="muted">No data.</div>;
  return (
    <div className="bars">
      {entries.map(([k, v]) => (
        <div className="bar-row" key={k} title={`${k.replace(/_/g, " ")}: ${v}`}>
          <span className="bar-label">{k.replace(/_/g, " ")}</span>
          <span className="bar-track">{v > 0 && <span className="bar-fill" style={{ width: `${Math.round((v / max) * 100)}%` }} />}</span>
          <span className="bar-value">{fmtNum(v)}</span>
        </div>
      ))}
    </div>
  );
}

/** Dates and measurements stay on one line. */
const solid = (v: string) => v.replace(/ /g, "\u00a0");
export const fmtTime = (iso: string | null | undefined) => (iso ? solid(new Date(iso).toLocaleString()) : "—");
export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} kB` : `${(n / 1048576).toFixed(1)} MB`);

/** Run an API mutation with pending and error state. */
export function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const run = useCallback(async (fn: () => Promise<unknown>): Promise<boolean> => {
    setPending(true);
    setError(null);
    try { await fn(); return true; } catch (e) { setError(toApiError(e)); return false; } finally { setPending(false); }
  }, []);
  return { pending, error, run };
}

export const fmtDay = (iso: string | null | undefined) => (iso ? solid(new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })) : "—");
export const fmtNum = (n: number) => n.toLocaleString();
export const fmtMs = (ms: number) => (ms < 1000 ? `${ms}\u00a0ms` : `${(ms / 1000).toFixed(1)}\u00a0s`);
export const words = (v: string) => v.replace(/_/g, " ");

export function PageHead({ title, lead, children, name }: { title: ReactNode; lead?: ReactNode; children?: ReactNode; name?: string }) {
  const label = name ?? (typeof title === "string" ? title : "");
  useEffect(() => {
    document.title = label ? `${label} - APIsec` : "APIsec";
    return () => { document.title = "APIsec"; };
  }, [label]);
  return (
    <div className="page-head">
      <div><h1>{title}</h1>{lead && <p className="lead">{lead}</p>}</div>
      {children && <div className="actions">{children}</div>}
    </div>
  );
}

const SAFE = ["GET", "HEAD", "OPTIONS"];
/** Methods that can change state are filled, read-only ones are outlined. */
export function Method({ value }: { value: string }) {
  return <span className={`method ${SAFE.includes(value) ? "" : "writes"}`}>{value}</span>;
}

export const AUTH_LABEL: Record<AuthClass, string> = {
  observed_required: "required, observed", declared_but_open: "declared, answered without", declared: "declared", open: "answered without", unknown: "unknown",
};
const AUTH_TONE: Record<AuthClass, string> = { observed_required: "ok", declared_but_open: "warn", declared: "info", open: "", unknown: "muted" };
export function Auth({ value }: { value: AuthClass }) {
  return <span className={`pill ${AUTH_TONE[value] ?? ""}`}>{AUTH_LABEL[value] ?? words(value)}</span>;
}

/** An address that may only wrap in front of a slash, unless a single segment is too long for the line. */
export function Path({ value }: { value: string }) {
  return <>{value.split(/(?=\/)/).map((part, i) => <Fragment key={i}>{i > 0 && <wbr />}{part}</Fragment>)}</>;
}

export function EndpointLink({ base, e }: { base: string; e: EndpointBrief }) {
  return <span className="ep"><Method value={e.method} /><Link to={`${base}/endpoints/${e.id}`}><Path value={e.host + e.path_template} /></Link></span>;
}

export type TabDef<K extends string> = { key: K; label: string; count?: number };
/** Tabs with the standard keyboard pattern: arrow keys move, Home and End jump. */
export function Tabs<K extends string>({ tabs, value, onChange, label }: { tabs: TabDef<K>[]; value: K; onChange: (k: K) => void; label: string }) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const move = (i: number) => { const t = tabs[(i + tabs.length) % tabs.length]; onChange(t.key); refs.current[t.key]?.focus(); };
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((t, i) => (
        <button key={t.key} type="button" role="tab" id={`tab-${t.key}`} aria-controls={t.key === value ? `panel-${t.key}` : undefined} aria-selected={t.key === value} tabIndex={t.key === value ? 0 : -1}
          ref={(el) => { refs.current[t.key] = el; }} onClick={() => onChange(t.key)}
          onKeyDown={(e) => {
            if (e.key === "ArrowRight") move(i + 1);
            else if (e.key === "ArrowLeft") move(i - 1);
            else if (e.key === "Home") move(0);
            else if (e.key === "End") move(tabs.length - 1);
            else return;
            e.preventDefault();
          }}>
          {t.label}{t.count !== undefined && <span className="count">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function TabPanel({ of, hidden, children }: { of: string; hidden?: boolean; children: ReactNode }) {
  return <div role="tabpanel" id={`panel-${of}`} aria-labelledby={`tab-${of}`} className="page-panel" hidden={hidden}>{children}</div>;
}

/** Two-step button for actions that cannot be undone. Focus starts on the harmless choice and returns afterwards. */
export function Confirm({ label, question, onConfirm, disabled }: { label: string; question: string; onConfirm: () => void; disabled?: boolean }) {
  const [asking, setAsking] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const returning = useRef(false);
  useEffect(() => { if (!asking && returning.current) { returning.current = false; trigger.current?.focus(); } }, [asking]);
  const close = () => { returning.current = true; setAsking(false); };
  if (!asking) return <button ref={trigger} type="button" className="btn small danger" disabled={disabled} onClick={() => setAsking(true)}>{label}</button>;
  return (
    <span className="confirm" role="group" aria-label={question} onKeyDown={(e) => { if (e.key === "Escape") close(); }}>
      <span>{question}</span>
      <button type="button" className="btn small danger solid" onClick={() => { close(); onConfirm(); }}>{label}</button>
      <button type="button" className="btn small" autoFocus onClick={close}>Keep</button>
    </span>
  );
}

/** One series of columns over ordered categories, with the same values as a table for keyboard and screen reader use. */
export function Columns({ data, label, unit, format = fmtNum }: { data: { name: string; value: number; note?: string }[]; label: string; unit: string; format?: (n: number) => string }) {
  const [active, setActive] = useState<number | null>(null);
  const max = Math.max(0, ...data.map((d) => d.value));
  const shown = active !== null ? data[active] : null;
  return (
    <figure className="columns" aria-label={label} style={{ "--span": `${Math.max(360, data.length * 44)}px` } as CSSProperties}>
      <figcaption>{label}<span className="read">{shown ? `${shown.name}: ${format(shown.value)}${shown.note ? `, ${shown.note}` : ""}` : max ? `highest ${format(max)}` : "nothing to show"}</span></figcaption>
      <div className="chart">
      <div className="plot" aria-hidden="true" onMouseLeave={() => setActive(null)}>
        {data.map((d, i) => <div key={d.name} className="col" onMouseEnter={() => setActive(i)} onClick={() => setActive(i)}><span style={{ height: max ? `${Math.max(d.value ? 2 : 0, (d.value / max) * 100)}%` : 0 }} /></div>)}
      </div>
      <div className="axis" aria-hidden="true"><span>{data[0]?.name}</span>{data.length > 1 && <span>{data[data.length - 1].name}</span>}</div>
      </div>
      <details className="small"><summary>Show as a table</summary>
        <Table><thead><tr><th>When</th><th className="nums">{unit}</th><th>Detail</th></tr></thead><tbody>{data.map((d) => <tr key={d.name}><td>{d.name}</td><td className="nums">{format(d.value)}</td><td>{d.note}</td></tr>)}</tbody></Table>
      </details>
    </figure>
  );
}

const ICONS: Record<string, string> = {
  projects: "M3 6h6l2 2h10v11H3z", overview: "M4 13h6V4H4zM14 20h6V4h-6zM4 20h6v-3H4z", endpoints: "M4 6h16M4 12h16M4 18h10",
  structure: "M12 4v5M6 20v-5h12v5M12 9v6M9 4h6", changes: "M4 17l5-5 4 3 7-8M15 7h5v5", coverage: "M12 3l8 3v6c0 5-3.500 7.500-8 9-4.500-1.500-8-4-8-9V6z",
  scans: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5", scope: "M12 3v4M12 17v4M3 12h4M17 12h4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  analyst: "M4 5h16v11H10l-5 4v-4H4zM8 9h8M8 12h5", team: "M9 11a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7zM3 20c0-4 2.500-6 6-6s6 2 6 6M16 5a3 3 0 0 1 0 6M18 14c2 .7 3 2.700 3 6",
  research: "M5 4h10l4 4v12H5zM9 12h6M9 16h6", ai: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  integrations: "M9 4v5M15 4v5M6 9h12v3a6 6 0 0 1-12 0zM12 18v3", users: "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-5 3-7 8-7s8 2 8 7",
  menu: "M4 7h16M4 12h16M4 17h16", close: "M6 6l12 12M18 6L6 18",
};
export function Icon({ name }: { name: string }) {
  return <svg className="icon" viewBox="0 0 24 24" aria-hidden="true"><path d={ICONS[name]} /></svg>;
}
