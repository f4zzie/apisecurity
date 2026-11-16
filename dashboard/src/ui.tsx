import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

/** Load data from the API with explicit loading / error / empty handling and optional polling. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[], pollMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    try {
      setData(await fnRef.current());
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "error", String(e)));
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    setLoading(true);
    void reload();
    if (!pollMs) return;
    const t = setInterval(() => void reload(), pollMs);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, pollMs, reload]);
  return { data, error, loading, reload };
}

export function Async<T>({ state, children, empty }: {
  state: { data: T | null; error: ApiError | null; loading: boolean; reload: () => void };
  children: (data: T) => ReactNode; empty?: (data: T) => boolean;
}) {
  if (state.loading && state.data === null) return <div className="state" role="status">Loading…</div>;
  if (state.error && state.data === null)
    return (
      <div className="state error" role="alert">
        <strong>Could not load this.</strong> {state.error.message}{" "}
        <button className="btn small" onClick={() => state.reload()}>Retry</button>
      </div>
    );
  if (state.data === null) return null;
  if (empty?.(state.data)) return null;
  return <>{children(state.data)}</>;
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
  completed: "ok", live: "ok", validated: "ok", ok: "ok", included: "ok",
  running: "info", queued: "info", planned: "info", cancelling: "warn", auth_required: "info",
  failed: "bad", timeout: "bad", error: "bad",
  cancelled: "muted", unavailable: "muted", skipped: "muted", unvalidated: "muted", not_found: "muted", pending: "muted",
  wildcard_suspected: "warn", method_not_allowed: "warn", guessed: "warn", blocked_by_scope: "warn",
};
export function Pill({ value, tone }: { value: string; tone?: string }) {
  return <span className={`pill ${tone ?? TONE[value] ?? ""}`}>{value.replace(/_/g, " ")}</span>;
}

export function Card({ title, actions, children }: { title?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      {(title || actions) && <header><h2>{title}</h2><div className="actions">{actions}</div></header>}
      <div className="card-body">{children}</div>
    </section>
  );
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
        <div className="bar-row" key={k}>
          <span className="bar-label">{k.replace(/_/g, " ")}</span>
          <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.round((v / max) * 100)}%` }} /></span>
          <span className="bar-value">{v}</span>
        </div>
      ))}
    </div>
  );
}

export const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "—");
export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} kB` : `${(n / 1048576).toFixed(1)} MB`);

/** Run an API mutation with pending and error state. */
export function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const run = useCallback(async (fn: () => Promise<unknown>): Promise<boolean> => {
    setPending(true);
    setError(null);
    try { await fn(); return true; } catch (e) { setError(e instanceof ApiError ? e : new ApiError(0, "error", String(e))); return false; } finally { setPending(false); }
  }, []);
  return { pending, error, run };
}
