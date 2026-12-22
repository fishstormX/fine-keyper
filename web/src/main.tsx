import { useState, useEffect, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  Inbox,
  KeyRound,
  Folder,
  Zap,
  Boxes,
  History,
  Lock,
  Plus,
  Search,
  X,
  Sun,
  Moon,
  Globe,
  ArrowRight,
  ShieldCheck,
  CircleCheck,
  Settings2,
  BookOpen,
} from "lucide-react";
import {
  displayError,
  languages,
  preference,
  systemLanguage,
  translate,
} from "./i18n";
import "./style.css";
import { AccessSettings } from "./AccessSettings";

type Item = {
  name: string;
  group: string;
  mode: string;
  fields: string[];
  tags: string[] | null;
  description: string;
  disabled: boolean;
  updated: string;
};
type Action = {
  source: string;
  approved?: string;
  requested?: boolean;
  rule?: string;
};
type Vault = {
  credentials: Item[];
  groups: string[];
  actions: Record<string, Action>;
  audit: {
    at: string;
    event: string;
    name: string;
    rule?: string;
    digest?: string;
  }[];
  system: boolean;
};
type Form = {
  op: string;
  name: string;
  item?: Item;
  source?: string;
  script?: string;
  digest?: string;
  updated?: string;
  problem?: string;
  type?: string;
  inject?: string[];
};
const icon = [
  KeyRound,
  Folder,
  Zap,
  Boxes,
  History,
  BookOpen,
  Settings2,
  Inbox,
];
let token = "";
async function request(op: string, data: object = {}) {
  const res = await fetch("/api", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: JSON.stringify({ ...data, op }),
    cache: "no-store",
  }).catch(() => {
    throw Error("local service unavailable");
  });
  const msg = await res.json().catch(() => null);
  if (!res.ok) throw Error(msg?.error || "local service unavailable");
  return msg;
}
function App() {
  const [selected, selectLanguage] = useState(preference);
  const [system, setSystem] = useState(systemLanguage);
  const lang = selected === "auto" ? system : selected;
  useEffect(() => {
    const update = () => setSystem(systemLanguage());
    window.addEventListener("languagechange", update);
    return () => window.removeEventListener("languagechange", update);
  }, []);
  const [dark, theme] = useState(localStorage.theme === "dark");
  const t = translate(lang);
  const names = [
    t("Credentials"),
    t("Groups"),
    t("Actions"),
    t("Templates"),
    t("Activity"),
    t("Agent Skills"),
    t("Settings"),
    t("Pending actions"),
  ];
  const [v, set] = useState<Vault>(),
    [templates, providers] = useState<Record<string, string>>({});
  const [page, go] = useState(0),
    [q, query] = useState(""),
    [group, filter] = useState("");
  const [f, modal] = useState<Form>(),
    [err, error] = useState(""),
    [busy, wait] = useState(false),
    [result, show] = useState("");
  const [dirtyAccess, setDirtyAccess] = useState(false);
  const [fields, keys] = useState<string[]>(["token"]);
  function close() {
    modal(undefined);
    error("");
    show("");
    keys(["token"]);
  }
  function open(form: Form) {
    close();
    keys(form.item?.fields || ["token"]);
    modal(form);
  }
  function jump(i: number) {
    close();
    go(i);
    if (i === 7 || i === 2 || i === 4) void perform(load);
    query("");
    filter("");
  }
  function clear() {
    close();
    set(undefined);
    providers({});
    token = "";
    jump(0);
  }
  async function load() {
    const data = await request("list");
    set(data);
  }
  async function perform(fn: () => Promise<void>) {
    if (busy) return;
    wait(true);
    error("");
    try {
      await fn();
    } catch (e) {
      const msg = (e as Error).message;
      if (
        msg.includes("authentication required") ||
        msg.includes("vault locked")
      )
        clear();
      error(msg);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : lang;
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }, [lang, dark]);
  useEffect(() => {
    if (!v) return;
    const id = setInterval(() => {
      if (!busy) void perform(load);
    }, 30000);
    return () => clearInterval(id);
  }, [v, busy]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy]);
  const modes = (
    <>
      <label className="language-picker" title={t("Language")}>
        <Globe aria-hidden="true" />
        <select
          aria-label={t("Language")}
          value={selected}
          onChange={(e) => {
            localStorage.setItem("lang", e.target.value);
            selectLanguage(preference());
          }}
        >
          <option value="auto">{t("System language")}</option>
          {Object.entries(languages).map(([code, name]) => (
            <option key={code} value={code}>
              {name}
            </option>
          ))}
        </select>
      </label>
      <button
        aria-label={t("Theme")}
        onClick={() => {
          localStorage.theme = dark ? "light" : "dark";
          theme(!dark);
        }}
      >
        {dark ? <Sun /> : <Moon />}
      </button>
    </>
  );
  const auth = (
    <label>
      {t("Vault password")}
      <input
        required
        name="password"
        type="password"
        autoComplete="off"
        placeholder="••••••••••••"
      />
    </label>
  );
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const str = (k: string) => String(data.get(k) || "");
    void perform(async () => {
      if (!v) {
        token = (await request("login", { password: str("password") })).token;
        providers(await request("templates"));
        await load();
        return;
      }
      if (!f) return;
      const { op, name } = f;
      const body: Record<string, unknown> = {
        name: str("name") || name,
        ...(data.has("password") ? { password: str("password") } : {}),
      };
      if (op === "add" || op === "update") {
        body.item = {
          name: body.name,
          mode: str("mode") || f.item?.mode,
          description: str("description"),
          group: str("group"),
          tags: str("tags")
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean),
          disabled: f.item?.disabled,
        };
        body.values = Object.fromEntries(
          fields.map((_, i) => [str("key" + i), str("value" + i)]),
        );
        if (Object.keys(body.values as object).length !== fields.length)
          throw Error("Duplicate field");
      }
      if (op === "action.save") {
        body.source = f.source;
        body.script = f.script;
        body.name = "";
      }
      if (op === "action.approve") {
        body.digest = f.digest;
        body.updated = f.updated;
      }
      if (op === "run") {
        try {
          body.values = JSON.parse(str("inputs") || "{}");
        } catch {
          throw Error("Invalid JSON input");
        }
      }
      const response = await request(op, body);
      if (op === "get" || op === "run") {
        show(JSON.stringify(response, null, 2));
        modal({ op: "result", name });
      } else close();
      await load();
    });
  }
  const warning = err && (
    <p className="warning" role="alert">
      {displayError(lang, err)}
    </p>
  );
  if (!v)
    return (
      <div className="login">
        <div className="right">{modes}</div>
        <form onSubmit={submit}>
          <div className="brand">Fine Keyper</div>
          <Lock className="big" />
          <h1>{t("Unlock your vault")}</h1>
          <p>
            {t(
              "Local to this device. Use the password you set with keyper init.",
            )}
          </p>
          {auth}
          {warning}
          <button className="primary" disabled={busy}>
            {t("Unlock")}
            <ArrowRight />
          </button>
        </form>
      </div>
    );
  const items = v.credentials.filter(
    (c) =>
      (!group || c.group === group) &&
      [c.name, c.group, c.description, ...(c.tags || [])]
        .join(" ")
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  const actions = Object.entries(v.actions);
  const pending = actions.filter(([, b]) => !b.approved);
  const counts = [
    v.credentials.length,
    v.groups.length,
    actions.length,
    Object.keys(templates).length,
    undefined,
    undefined,
    undefined,
    pending.length,
  ];
  const btn = (
    op: string,
    name: string,
    label: string,
    item?: Item,
    source?: string,
  ) => (
    <button
      disabled={busy}
      onClick={() => {
        if (op === "action.save" && source) {
          void perform(async () =>
            open({ op, name, ...(await request("action.parts", { source })) }),
          );
        } else open({ op, name, item, source });
      }}
    >
      {label}
    </button>
  );
  const titles: Record<string, string> = {
    add: t("Add credential"),
    update: t("Replace all values"),
    get: t("Reveal manual credential"),
    group: t("New group"),
    delete: t("Delete credential"),
    enable: t("Enable"),
    disable: t("Disable"),
    "action.save": t("Save action draft"),
    "action.approve": t("Review and approve"),
    "action.disable": t("Revoke approval"),
    "action.delete": t("Delete action"),
    run: t("Run action"),
    result: t("Result"),
  };
  const editing = f?.op === "add" || f?.op === "update";
  return (
    <div className="app">
      <aside>
        <div className="brand">Fine Keyper</div>
        <small>{t("WORKSPACE")}</small>
        <nav>
          {[0, 1, 2, 7, 3, 4, 5, 6].map((i) => {
            const label = names[i];
            const Icon = icon[i];
            return (
              <button
                key={i}
                className={i === page ? "active" : ""}
                onClick={() => {
                  if (
                    i === page ||
                    !dirtyAccess ||
                    window.confirm(t("Discard unsaved permission changes?"))
                  )
                    jump(i);
                }}
              >
                <Icon />
                {label}
                <span>{counts[i]}</span>
              </button>
            );
          })}
        </nav>
        <div className="foot">
          <ShieldCheck />
          {t("Local vault")}
        </div>
      </aside>
      <main>
        <header>
          <span>
            <i />
            {t("Unlocked")}
          </span>
          {modes}
          <button
            disabled={busy}
            onClick={() =>
              perform(async () => {
                await request("lock");
                clear();
              })
            }
          >
            <Lock />
            {t("Lock")}
          </button>
        </header>
        <section>
          <div className="headline">
            <h1>{names[page]}</h1>
            {page === 7 && (
              <button disabled={busy} onClick={() => perform(load)}>
                {t("Refresh")}
              </button>
            )}
            {page < 3 && (
              <button
                className="primary"
                onClick={() =>
                  open({ op: ["add", "group", "action.save"][page], name: "" })
                }
              >
                <Plus />
                {[titles.add, titles.group, t("New action")][page]}
              </button>
            )}
          </div>
          {!f && warning}
          {page === 0 && (
            <>
              <div className="filters">
                <div className="search">
                  <Search />
                  <input
                    placeholder={t("Search names, tags or descriptions")}
                    value={q}
                    onChange={(e) => query(e.target.value)}
                  />
                </div>
                <select value={group} onChange={(e) => filter(e.target.value)}>
                  <option value="">{t("All groups")}</option>
                  {v.groups.map((g) => (
                    <option key={g}>{g}</option>
                  ))}
                </select>
              </div>
              {items.length === 0 && (
                <div className="empty">
                  <KeyRound />
                  <h2>
                    {v.credentials.length
                      ? t("No matches")
                      : t("Your first credential")}
                  </h2>
                  <p>
                    {t(
                      "Use Manual to retrieve a value later. Choose Managed for approved actions only.",
                    )}
                  </p>
                </div>
              )}
              <div className="grid">
                {items.map((c) => (
                  <article key={c.name}>
                    <div className="row">
                      <b className="avatar">
                        {c.name.slice(0, 2).toUpperCase()}
                      </b>
                      <div>
                        <h3>{c.name}</h3>
                        <p>{c.group}</p>
                      </div>
                      <em className={c.disabled ? "disabled" : c.mode}>
                        {c.disabled
                          ? t("Disabled")
                          : c.mode === "manual"
                            ? t("Manual")
                            : t("Managed")}
                      </em>
                    </div>
                    <p>{c.description || c.fields.join(" · ")}</p>
                    <div className="meta">
                      {c.tags?.map((x) => <span key={x}>#{x} </span>)}
                      {new Date(c.updated).toLocaleDateString(lang)}
                    </div>
                    <div className="buttons">
                      {btn("update", c.name, t("Replace"), c)}
                      {c.mode === "manual" &&
                        !c.disabled &&
                        btn("get", c.name, t("Reveal"))}
                      {btn(
                        c.disabled ? "enable" : "disable",
                        c.name,
                        c.disabled ? titles.enable : titles.disable,
                      )}
                      {btn("delete", c.name, t("Delete"))}
                    </div>
                  </article>
                ))}
              </div>
            </>
          )}
          {page === 1 &&
            v.groups.map((g) => (
              <button
                key={g}
                className="line"
                onClick={() => {
                  jump(0);
                  filter(g);
                }}
              >
                <Folder />
                {g}
                <span>{v.credentials.filter((x) => x.group === g).length}</span>
                <ArrowRight />
              </button>
            ))}
          {(page === 2 || page === 7) && (
            <>
              <p>
                {page === 7
                  ? t(
                      "Requests and drafts cannot run until approved. Check the full source before approving.",
                    )
                  : t(
                      "Start with a template or add YAML. Editing revokes approval.",
                    )}
              </p>
              {page === 7 && !pending.length && (
                <article>{t("No actions awaiting review.")}</article>
              )}
              {(page === 7 ? pending : actions).map(([name, b]) => (
                <article key={name}>
                  <div className="row">
                    <Zap />
                    <h3>{name}</h3>
                    <em className={b.approved ? "" : "manual"}>
                      {b.approved
                        ? b.rule
                          ? t("Policy · ") + b.rule
                          : t("Approved")
                        : b.requested
                          ? t("Requested")
                          : t("Draft")}
                    </em>
                  </div>
                  <div className="buttons">
                    {btn("action.save", name, t("Edit"), undefined, b.source)}
                    {b.approved ? (
                      <>
                        {btn("run", name, t("Run"))}
                        {btn("action.disable", name, t("Disable"))}
                      </>
                    ) : (
                      <button
                        onClick={() =>
                          perform(async () =>
                            open({
                              op: "action.approve",
                              name,
                              ...(await request("review", { name })),
                            }),
                          )
                        }
                      >
                        {t("Review")}
                      </button>
                    )}
                    {btn("action.delete", name, t("Delete"))}
                  </div>
                </article>
              ))}
            </>
          )}
          {page === 3 && (
            <div className="grid">
              {Object.entries(templates).map(([k, s]) => (
                <article key={k}>
                  <div className="row">
                    <Boxes />
                    <h3>{k}</h3>
                  </div>
                  <p>
                    {s.split("\n").find((x) => x.startsWith("url:")) ||
                      t("Fixed program · receives plaintext")}
                  </p>
                  {btn(
                    "action.save",
                    k + ".example",
                    t("Use template"),
                    undefined,
                    s,
                  )}
                </article>
              ))}
            </div>
          )}
          {page === 4 &&
            v.audit.map((a, i) => (
              <div key={i} className="line">
                <CircleCheck />
                {a.name}
                <code>{a.event}</code>
                {a.rule && (
                  <em>
                    {t("Rule · ")}
                    {a.rule}
                  </em>
                )}
                {a.digest && <code className="digest">{a.digest}</code>}
                <span>{new Date(a.at).toLocaleString(lang)}</span>
              </div>
            ))}
          {page === 5 && (
            <article>
              <h3>{t("Install the local Skill")}</h3>
              <p>
                Codex · Claude Code · Cursor · Antigravity · Pi · OpenCode · DSH
                · Hermes
              </p>
              <pre>keyper skill install --all{"\n"}keyper skill status</pre>
              <p>
                {t(
                  "Start a new agent session after installation. Only approved operations can run.",
                )}
              </p>
            </article>
          )}
          {page === 6 && (
            <>
              <AccessSettings
                lang={lang}
                request={request}
                onExpired={clear}
                onSaved={() => void perform(load)}
                onDirty={setDirtyAccess}
              />
              <article>
                <h3>
                  {v.system
                    ? t("System keyring configured")
                    : t("Password unlock")}
                </h3>
                <p>
                  {t(
                    "Lock to suspend automated use. Manual retrieval always requires your password.",
                  )}
                </p>
                <div className="buttons">{modes}</div>
              </article>
            </>
          )}
        </section>
      </main>
      {f && (
        <div className="overlay">
          <form
            key={f.op}
            className="dialog"
            onSubmit={submit}
            role="dialog"
            aria-label={titles[f.op]}
            autoComplete="off"
          >
            <div className="row">
              <h2>{titles[f.op]}</h2>
              <button
                type="button"
                aria-label={t("Close")}
                disabled={busy}
                onClick={close}
              >
                <X />
              </button>
            </div>
            {["add", "group"].includes(f.op) ? (
              <label>
                {t("Name")}
                <input name="name" defaultValue={f.name} required />
              </label>
            ) : (
              f.op !== "action.save" && <h3>{f.name}</h3>
            )}
            {editing && (
              <>
                <div className="pair">
                  <label>
                    {t("Mode")}
                    <select
                      name="mode"
                      defaultValue={f.item?.mode}
                      disabled={!!f.item}
                    >
                      <option value="managed">
                        {t("Managed · no reveal")}
                      </option>
                      <option value="manual">
                        {t("Manual · retrievable")}
                      </option>
                    </select>
                  </label>
                  <label>
                    {t("Group")}
                    <select
                      name="group"
                      defaultValue={f.item?.group || group || "default"}
                    >
                      {v.groups.map((g) => (
                        <option key={g}>{g}</option>
                      ))}
                    </select>
                  </label>
                </div>
                <label>
                  {t("Description")}
                  <input
                    name="description"
                    defaultValue={f.item?.description}
                  />
                </label>
                <label>
                  {t("Tags, comma separated")}
                  <input name="tags" defaultValue={f.item?.tags?.join(",")} />
                </label>
                {fields.map((x, i) => (
                  <div className="pair" key={i}>
                    <label>
                      {t("Field")}
                      <input name={"key" + i} defaultValue={x} required />
                    </label>
                    <label>
                      {t("Secret value")}
                      <input
                        type="password"
                        autoComplete="new-password"
                        name={"value" + i}
                        required
                      />
                    </label>
                  </div>
                ))}
                <div className="buttons">
                  <button type="button" onClick={() => keys([...fields, ""])}>
                    + {t("Add field")}
                  </button>
                  {fields.length > 1 && (
                    <button
                      type="button"
                      onClick={() => keys(fields.slice(0, -1))}
                    >
                      {t("Remove last")}
                    </button>
                  )}
                </div>
              </>
            )}
            {f.op === "action.save" && (
              <>
                <label>
                  {t("Import a YAML file or paste below")}
                  <input
                    type="file"
                    accept=".yaml,.yml"
                    disabled={busy}
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file)
                        void perform(async () => {
                          if (file.size > 256 * 1024)
                            throw Error("File exceeds 256 KiB");
                          const source = await file.text();
                          const parts = await request("action.parts", {
                            source,
                          });
                          if (
                            f.script &&
                            parts.script &&
                            f.script !== parts.script &&
                            !window.confirm(
                              t("Replace the Python code in this draft?"),
                            )
                          )
                            return;
                          modal({
                            ...f,
                            source: parts.source,
                            script: parts.script ?? f.script,
                          });
                        });
                    }}
                  />
                </label>
                <label>
                  {t(
                    "Use references only. Saving replaces the action with the same YAML name and revokes its approval.",
                  )}
                  <textarea
                    rows={f.script === undefined ? 13 : 7}
                    spellCheck={false}
                    name="source"
                    value={f.source || ""}
                    onChange={(e) => modal({ ...f, source: e.target.value })}
                    required
                  />
                </label>
                {f.script === undefined ? (
                  <button
                    type="button"
                    onClick={() =>
                      void perform(async () => {
                        const parts = await request("action.parts", {
                          source: f.source || "",
                        });
                        modal({
                          ...f,
                          source: parts.source,
                          script: parts.script ?? "",
                        });
                      })
                    }
                  >
                    <Plus />
                    {t("Attach Python script")}
                  </button>
                ) : (
                  <>
                    <div className="row">
                      <h3>Python</h3>
                      <button
                        type="button"
                        onClick={() => {
                          if (
                            !f.script ||
                            window.confirm(
                              t("Remove this script from the draft?"),
                            )
                          )
                            modal({ ...f, script: undefined });
                        }}
                      >
                        {t("Remove")}
                      </button>
                    </div>
                    <p>
                      {t(
                        "Use type: python in YAML and omit script. The reviewed copy includes both files.",
                      )}
                    </p>
                    <label>
                      {t("Open a Python file or paste the code below")}
                      <input
                        type="file"
                        accept=".py"
                        disabled={busy}
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          if (file)
                            void perform(async () => {
                              if (file.size > 256 * 1024)
                                throw Error("File exceeds 256 KiB");
                              const script = await file.text();
                              if (
                                f.script &&
                                f.script !== script &&
                                !window.confirm(
                                  t("Replace the Python code in this draft?"),
                                )
                              )
                                return;
                              modal({ ...f, script });
                            });
                        }}
                      />
                      <textarea
                        name="script"
                        spellCheck={false}
                        required
                        rows={10}
                        value={f.script}
                        onChange={(e) =>
                          modal({ ...f, script: e.target.value })
                        }
                      />
                    </label>
                  </>
                )}
              </>
            )}
            {f.op === "action.approve" && (
              <>
                <p className="warning">
                  {f.type === "command"
                    ? t(
                        "This program receives plaintext credentials. Trust its arguments and dependencies.",
                      )
                    : f.type === "python"
                      ? t(
                          "Python runs with your OS permissions. Review all code.",
                        )
                      : t("Review the destination, method and data sent.")}
                </p>
                <pre>{f.source}</pre>
                {f.problem ? (
                  <p className="warning">{displayError(lang, f.problem)}</p>
                ) : (
                  <code>{f.digest}</code>
                )}
                {f.type !== "http" && (
                  <>
                    <p>
                      {t(
                        "Review the code and type the exact action name in a private terminal.",
                      )}
                    </p>
                    {!!f.inject?.length && (
                      <p className="warning">
                        {t(
                          "This script can read, store or transmit these plaintext fields.",
                        )}{" "}
                        <strong>{f.inject.join(", ")}</strong>
                      </p>
                    )}
                    <code>
                      keyper action approve {f.name}
                      {f.inject?.length ? " --allow-plaintext" : ""}
                    </code>
                  </>
                )}
              </>
            )}
            {f.op === "run" && (
              <label>
                {t("Public inputs · JSON strings")}
                <textarea name="inputs" defaultValue="{}" />
              </label>
            )}
            {f.op === "result" ? (
              <pre>{result}</pre>
            ) : f.op === "action.approve" && f.type !== "http" ? null : (
              <>
                {!["run", "action.save", "action.approve"].includes(f.op) &&
                  auth}
                <button className="primary" disabled={busy || !!f.problem}>
                  {titles[f.op]}
                </button>
              </>
            )}
            {warning}
          </form>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
