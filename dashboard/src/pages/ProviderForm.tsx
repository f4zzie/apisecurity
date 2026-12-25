import { type FormEvent, useState } from "react";
import { api, type AiTask, type ModelInfo, type Provider, type ProviderConfig, type ProviderKind } from "../api";
import { ErrorNote, fmtNum, useAction, words } from "../ui";

type Header = { name: string; env: string };
const NUMBERS = [
  ["context_window", "Context window", "tokens; read from the provider when it reports one"],
  ["max_output_tokens", "Longest answer", "tokens"],
  ["timeout", "Time limit", "seconds before the next provider is tried"],
  ["price_in_per_mtok", "Input price", "US dollars per million tokens"],
  ["price_out_per_mtok", "Output price", "US dollars per million tokens"],
] as const;
const text = (v: unknown) => (v === undefined || v === null ? "" : String(v));

/** Add or change a provider. The browser only ever handles the NAMES of environment variables, never a credential. */
export function ProviderForm({ kinds, tasks, existing, taken, onSaved, onClose }: {
  kinds: ProviderKind[]; tasks: AiTask[]; existing?: Provider; taken: string[]; onSaved: () => void; onClose: () => void;
}) {
  const start = existing?.config ?? {};
  const [kindName, setKindName] = useState(existing?.kind ?? "openai_compatible");
  const [key, setKey] = useState(existing?.key ?? "");
  const [baseUrl, setBaseUrl] = useState(existing?.base_url ?? "");
  const [keyEnv, setKeyEnv] = useState(existing?.key_env ?? "");
  const [model, setModel] = useState(existing?.model ?? "");
  const [picked, setPicked] = useState<string[]>(existing?.tasks ?? []);
  const [options, setOptions] = useState<Record<string, string>>(() => Object.fromEntries(Object.entries(start).filter(([, v]) => typeof v !== "object").map(([k, v]) => [k, text(v)])));
  const [headers, setHeaders] = useState<Header[]>(() => Object.entries((start.headers_env ?? {}) as Record<string, string>).map(([name, env]) => ({ name, env })));
  const [models, setModels] = useState<ModelInfo[] | null>(null);
  const save = useAction();
  const list = useAction();
  const kind = kinds.find((k) => k.kind === kindName) ?? kinds[0];
  const set = (name: string, value: string) => setOptions({ ...options, [name]: value });

  const choose = (k: ProviderKind) => { setKindName(k.kind); setBaseUrl(""); setKeyEnv(k.key_env_hint); setModels(null); setModel(""); setOptions({}); setHeaders([]); };
  const config = (): ProviderConfig => {
    const out: ProviderConfig = {};
    for (const [k, v] of Object.entries(options)) {
      if (v === "" || v === "false") continue;
      out[k] = NUMBERS.some(([n]) => n === k) || typeof start[k] === "number" ? Number(v) : v === "true" ? true : v;
    }
    const named = headers.filter((h) => h.name.trim() && h.env.trim());
    if (named.length) out.headers_env = Object.fromEntries(named.map((h) => [h.name.trim(), h.env.trim()]));
    return out;
  };
  const load = () => list.run(async () => setModels(await api.draftModels({ kind: kind.kind, base_url: baseUrl.trim(), key_env: keyEnv.trim(), config: config() })));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await save.run(() => api.saveProvider(key, {
      kind: kind.kind, model: model.trim(), base_url: baseUrl.trim(), key_env: keyEnv.trim(), enabled: existing?.enabled ?? true, priority: existing?.priority ?? 100, tasks: picked, config: config(),
    }));
    if (ok) onSaved();
  };
  const plainHttp = /^http:\/\//i.test(baseUrl.trim()) && !/^http:\/\/(localhost|127\.|\[::1\])/i.test(baseUrl.trim());

  return (
    <form className="form" onSubmit={submit}>
      {existing ? <h2 className="wide">{existing.key}, {kind.title}</h2> : (
        <fieldset className="wide plain-set">
          <legend className="field-label">Type</legend>
          <div className="kinds">
            {kinds.map((k) => (
              <label key={k.kind} className="kind"><input type="radio" name="kind" checked={k.kind === kind.kind} onChange={() => choose(k)} />
                <span>{k.title}<small>{k.requires_base_url ? "you supply the base URL" : k.local ? "runs on your machine" : "hosted"}</small></span></label>
            ))}
          </div>
        </fieldset>
      )}
      {!existing && <label>Name<input required pattern="[a-z0-9][a-z0-9\-]*" placeholder="e.g. team-gateway" value={key} onChange={(e) => setKey(e.target.value)} /><small>{taken.includes(key) ? "This name is in use; saving replaces that provider." : "lower-case letters, digits and dashes"}</small></label>}
      <label>Base URL<input type="url" required={kind.requires_base_url} placeholder={kind.default_base_url || (kind.requires_base_url ? "https://gateway.example.com/v1" : "the vendor's own address")} value={baseUrl} onChange={(e) => { setBaseUrl(e.target.value); setModels(null); }} />
        <small>{kind.endpoint_path ? `Requests go to this address plus ${kind.endpoint_path}.` : "Leave empty for the default."}</small></label>
      <label>API key variable<input pattern="[A-Z_][A-Z0-9_]*" title="An environment variable name in upper case, not the key itself" placeholder={kind.key_env_hint || "none"} value={keyEnv} onChange={(e) => setKeyEnv(e.target.value)} autoComplete="off" spellCheck={false} />
        <small>Name of an environment variable on the server, in upper case. Never the key itself.{kind.requires_key ? "" : " Leave empty if none is needed."}</small></label>
      <div>
        <label>Model<input required={kind.requires_model} list="models" value={model} onChange={(e) => setModel(e.target.value)} autoComplete="off" spellCheck={false} />
          <small>{models ? `${fmtNum(models.length)} models offered by the provider.` : kind.requires_model ? "Type a name, or load the provider's list." : "Leave empty for the default."}</small></label>
        <datalist id="models">{models?.map((m) => <option key={m.id} value={m.id}>{m.context_window ? `${fmtNum(m.context_window)} tokens` : ""}</option>)}</datalist>
        <button type="button" className="btn small" onClick={load} disabled={list.pending}>{list.pending ? "Loading…" : "Load models"}</button>
      </div>
      <ErrorNote error={list.error} />
      {plainHttp && <label className="check wide"><input type="checkbox" checked={options.allow_http === "true"} onChange={(e) => set("allow_http", String(e.target.checked))} /> Allow unencrypted HTTP to this host. Prompts and the key can be read on the network.</label>}

      <details className="more wide">
        <summary>More options</summary>
        <div className="form">
          {NUMBERS.map(([name, label, hint]) => <label key={name}>{label}<input type="number" min={0} step="any" value={options[name] ?? ""} onChange={(e) => set(name, e.target.value)} /><small>{hint}</small></label>)}
          {kind.gateway_options && (
            <>
              <label>Structured output<select value={options.structured_output ?? ""} onChange={(e) => set("structured_output", e.target.value)}>
                <option value="">default for this type ({words(kind.structured_output)})</option><option value="json_schema">JSON schema</option><option value="json_object">JSON object</option><option value="prompt">instructions only</option></select>
                <small>Try a weaker mode if the gateway rejects requests. Answers are validated either way.</small></label>
              <label>Send the key as<select value={options.auth_header ?? ""} onChange={(e) => set("auth_header", e.target.value)}>
                <option value="">default</option><option value="authorization">Authorization: Bearer</option><option value="x-api-key">x-api-key</option><option value="api-key">api-key</option></select></label>
            </>
          )}
          {(kind.kind === "anthropic" || kind.kind === "anthropic_compatible") && <label>Thinking<select value={options.thinking ?? ""} onChange={(e) => set("thinking", e.target.value)}><option value="">default</option><option>adaptive</option><option>off</option></select></label>}
          {kind.openai_style && <label>Token limit field<select value={options.max_tokens_field ?? ""} onChange={(e) => set("max_tokens_field", e.target.value)}><option value="">default</option><option>max_tokens</option><option>max_completion_tokens</option></select></label>}
          {kind.embeddings && <label>Embedding model<input value={options.embedding_model ?? ""} onChange={(e) => set("embedding_model", e.target.value)} /><small>enables search by meaning in Research</small></label>}
          {kind.gateway_options && (
            <div className="wide">
              <span className="field-label">Extra headers</span>
              {headers.map((h, i) => (
                <div className="inline-form" key={i}>
                  <input aria-label={`Header ${i + 1} name`} placeholder="X-Tenant" value={h.name} onChange={(e) => setHeaders(headers.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} />
                  <input aria-label={`Header ${i + 1} variable`} pattern="[A-Z_][A-Z0-9_]*" title="An environment variable name in upper case" placeholder="environment variable with its value" value={h.env} onChange={(e) => setHeaders(headers.map((x, j) => (j === i ? { ...x, env: e.target.value } : x)))} />
                  <button type="button" className="btn small" onClick={() => setHeaders(headers.filter((_, j) => j !== i))}>Remove</button>
                </div>
              ))}
              <div className="inline-form"><button type="button" className="btn small" onClick={() => setHeaders([...headers, { name: "", env: "" }])}>Add header</button></div>
            </div>
          )}
          <div className="wide">
            <span className="field-label">Use only for</span>
            <div className="checks">{tasks.filter((t) => t.status === "available").map((t) => <label key={t.name} className="check"><input type="checkbox" checked={picked.includes(t.name)} onChange={(e) => setPicked(e.target.checked ? [...picked, t.name] : picked.filter((x) => x !== t.name))} /> {words(t.name)}</label>)}</div>
            <span className="hint-text">None selected means every task.</span>
          </div>
        </div>
      </details>
      <ErrorNote error={save.error} />
      <div className="actions wide"><button className="btn primary" disabled={save.pending}>{existing ? "Save changes" : "Add provider"}</button><button type="button" className="btn" onClick={onClose}>Cancel</button></div>
    </form>
  );
}
