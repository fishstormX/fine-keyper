import { useState, useEffect, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  Inbox,
  Timer,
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
import {
  Templates,
  ActionSummary,
  type ActionDetails,
  type Template,
} from "./Templates";
import {
  AccessSettings,
  operations,
  modeLabels,
  type Mode,
  type Grants,
  RoleRequestFields,
} from "./AccessSettings";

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
type Ticket = {
  ownerInput?: boolean;
  setup?: boolean;
  mode?: Mode;
  id: string;
  name: string;
  actor: { id: string; role?: string };
  op: keyof typeof operations;
  status: string;
  expires: number;
  snapshot: string;
};
type Vault = {
  uiVerify?: boolean;
  requests?: Ticket[];
  accounts?: Record<string, string>;
  credentials: Item[];
  groups: string[];
  actions: Record<string, Action>;
  details?: Record<string, ActionDetails>;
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
  enableAccess?: boolean;
  defaultGrants?: Grants;
  requesterGrants?: Grants;
  builtin?: boolean;
  ticket?: Ticket;
  inputs?: Record<string, string>;
  fields?: string[];
  itemInfo?: Item;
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
// The complementary half is an HttpOnly cookie scoped to /api.
const sessionKey = "keyper.session";
let token = localStorage.getItem(sessionKey) ?? "";
async function request(op: string, data: object = {}) {
  const res = await fetch("/api", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Keyper " + token,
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
// Keep the YAML visible and authoritative. Only edit an unambiguous
// top-level line. Block scalars, aliases and flow mappings stay in YAML.
function DescriptionField({
  source,
  change,
  label,
}: {
  source: string;
  change: (source: string) => void;
  label: string;
}) {
  const line = /^description:[ \t]*(.*)$/m.exec(source);
  let value = "";
  if (line) {
    try {
      value = JSON.parse(line[1]);
      if (typeof value !== "string" || /[\r\n]/.test(value)) return null;
    } catch {
      return null;
    }
  } else if (
    /^(?:[ \t]*[{"']|---|%|[ \t]+description:)/.test(source) ||
    /^["']description["']\s*:/m.test(source)
  )
    return null;
  return (
    <label>
      {label}
      <input
        name="description"
        value={value}
        onChange={(event) => {
          const next = event.target.value;
          const text = "description: " + JSON.stringify(next);
          change(
            line
              ? source.slice(0, line.index) +
                  text +
                  source.slice(line.index + line[0].length)
              : text + "\n" + source,
          );
        }}
      />
    </label>
  );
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
    t("Pending approvals"),
  ];
  const [v, set] = useState<Vault>(),
    [templates, providers] = useState<Record<string, Template>>({});
  const [page, go] = useState(0),
    [q, query] = useState(""),
    [group, filter] = useState("");
  const [f, modal] = useState<Form>(),
    [err, error] = useState(""),
    [busy, wait] = useState(false),
    [result, show] = useState("");
  const [clock, setClock] = useState(() => Date.now() / 1000);
  const [history, setHistory] = useState(false);
  useEffect(() => {
    if (!v?.requests?.some((r) => r.status === "pending")) return;
    const timer = setInterval(() => setClock(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, [v]);
  const [dirtyAccess, setDirtyAccess] = useState(false);
  const [newRole, setNewRole] = useState(false);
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
    if (i === 3)
      void perform(async () => providers(await request("templates")));
    query("");
    filter("");
  }
  function clear() {
    close();
    set(undefined);
    setNewRole(false);
    providers({});
    if (token && localStorage.getItem(sessionKey) === token)
      localStorage.removeItem(sessionKey);
    token = "";
    jump(0);
  }
  const [restoring, setRestoring] = useState(!!token);
  useEffect(() => {
    if (!token) return;
    void (async () => {
      try {
        providers(await request("templates"));
        await load();
      } catch (e) {
        clear();
        if ((e as Error).message === "local service unavailable")
          error((e as Error).message);
      } finally {
        setRestoring(false);
      }
    })();
  }, []);
  useEffect(() => {
    if (
      !v ||
      busy ||
      dirtyAccess ||
      (f && !(f.op === "result" && f.ticket?.op === "role.add"))
    )
      return;
    function followLink() {
      if (location.hash === "#new-role") {
        window.history.replaceState(null, "", location.pathname);
        setNewRole(true);
        go(6);
        return;
      }
      const link =
        /^#(new-role|role-request|new-credential)=([a-f0-9]{24})$/.exec(
          location.hash,
        );
      if (!link) return;
      const [, kind, id] = link;
      window.history.replaceState(null, "", location.pathname);
      go(7);
      setHistory(false);
      void perform(async () => {
        const info = await request(
          kind === "new-role" ? "role.setup.open" : "approval.show",
          { ticket: id },
        );
        await load();
        if (info.id !== id) return;
        if (kind === "new-credential") {
          if (info.op === "key.add" && info.ownerInput)
            open({
              op: "approval.approve",
              name: info.name,
              ticket: info,
              fields: info.fields,
            });
          return;
        }
        if (info.op === "role.add")
          open({
            op: "approval.approve",
            name: "",
            ticket: info,
            enableAccess: info.enableAccess,
            defaultGrants: info.defaultGrants,
            requesterGrants: info.requesterGrants,
          });
      });
    }
    followLink();
    window.addEventListener("hashchange", followLink);
    return () => window.removeEventListener("hashchange", followLink);
  }, [!!v, busy, dirtyAccess, f]);
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === sessionKey && token && event.newValue !== token)
        clear();
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);
  async function load() {
    const data = await request("list");
    setClock(Date.now() / 1000);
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
    if (f?.ticket && f.ticket.expires <= Date.now() / 1000) {
      setClock(Date.now() / 1000);
      return;
    }
    const data = new FormData(e.currentTarget);
    const str = (k: string) => String(data.get(k) || "");
    void perform(async () => {
      if (!v) {
        token = (await request("login", { password: str("password") })).token;
        localStorage.setItem(sessionKey, token);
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
      if (op === "action.save" || op === "template.save") {
        body.source = f.source;
        body.script = f.script;
        if (op === "action.save") body.name = "";
      }
      if (op === "template.save" || op === "template.delete")
        body.digest = f.digest;
      if (op === "ui.verification") body.verify = !v.uiVerify;
      if (f.ticket) {
        body.ticket = f.ticket.id;
        body.updated = f.ticket.snapshot;
        body.digest = f.digest;
      }
      if (op === "approval.approve" && f.ticket?.ownerInput) {
        body.values = Object.fromEntries(
          (f.fields ?? []).map((field, i) => [field, str("secret" + i)]),
        );
      }
      if (op === "approval.approve" && f.ticket?.op === "role.add") {
        body.roleGrants = Object.fromEntries(
          Object.keys(operations).map((key) => [key, str(key)]),
        );
        body.confirmIncrease = data.has("confirmIncrease");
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
      if (op === "template.save" || op === "template.delete")
        providers(await request("templates"));
      if (
        op === "approval.approve" &&
        f.ticket?.op === "role.add" &&
        response.createdRole
      ) {
        show(
          t("The agent can now retrieve this role name with its ticket.") +
            "\n\n" +
            t("Role name") +
            " · " +
            response.createdRole +
            "\n" +
            t("Ticket") +
            " · " +
            f.ticket.id,
        );
        modal({ op: "result", name: response.createdRole, ticket: f.ticket });
      } else if (op === "get" || op === "run") {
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
  if (restoring) return null;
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
              "Use your keyper init password. This browser stays signed in for up to 24 hours.",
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
  const tickets = v.requests ?? [];
  const expired = (r: Ticket) => r.status === "expired" || r.expires <= clock;
  const pending = tickets.filter((r) => !expired(r));
  const past = tickets.filter(expired);
  function reviewTicket(ticket: Ticket) {
    void perform(async () => {
      const info = await request("approval.show", { ticket: ticket.id });
      if (info.snapshot !== ticket.snapshot)
        throw Error(
          "request unavailable, expired or changed; submit a fresh request",
        );
      open({
        op: "approval.approve",
        name: ticket.name,
        ticket,
        ...info.review,
        inputs: info.inputs,
        fields: info.fields,
        itemInfo: info.item,
        enableAccess: info.enableAccess,
        defaultGrants: info.defaultGrants,
        requesterGrants: info.requesterGrants,
      });
    });
  }
  function remaining(ticket: Ticket) {
    if (expired(ticket)) return null;
    const seconds = ticket.expires - Math.floor(clock);
    const time = [Math.floor(seconds / 60), seconds % 60]
      .map((n) => String(n).padStart(2, "0"))
      .join(":");
    return (
      <span
        role="timer"
        className={seconds <= 60 ? "countdown urgent" : "countdown"}
      >
        <Timer />
        {t("Time left")} {time}
      </span>
    );
  }
  const accounts = v.accounts;
  function ticketLabel(ticket: Ticket) {
    return (
      <p>
        {t(operations[ticket.op])} · {t("System account")}{" "}
        <bdi>{accounts?.[ticket.actor.id] || t("Unknown account")}</bdi> ·{" "}
        {t("Model role")}{" "}
        <bdi>
          {ticket.setup
            ? t("Unassigned")
            : ticket.actor.role || t("Default role")}
        </bdi>
        <br />
        {(ticket.mode === "ask" || ticket.mode === "ask_no_password") && (
          <>
            <strong>{t(modeLabels[ticket.mode])}</strong> ·{" "}
          </>
        )}
        {remaining(ticket)}
        {expired(ticket) ? t("Expired") : t("Expires")} ·{" "}
        {new Date(ticket.expires * 1000).toLocaleString(lang)}
      </p>
    );
  }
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
    "template.save": t("Save template"),
    "template.delete": f?.builtin
      ? t("Restore original")
      : t("Delete template"),
    "action.save": t("Save action draft"),
    "action.approve": t("Review and approve"),
    "action.disable": t("Revoke approval"),
    "action.delete": t("Delete action"),
    run: t("Run action"),
    "ui.verification": v.uiVerify
      ? t("Turn off password checks")
      : t("Turn on password checks"),
    "approval.approve": f?.ticket?.ownerInput
      ? t("Save managed credential")
      : f?.ticket?.op === "role.add"
        ? t("Approve and create role")
        : t("Review and approve"),
    "approval.reject": t("Reject"),
    result: t("Result"),
  };
  const approvalMode =
    f?.op === "approval.approve" ? f.ticket?.mode : undefined;
  const requiresPassword =
    f?.op === "ui.verification" ||
    approvalMode === "ask" ||
    (approvalMode !== "ask_no_password" && v.uiVerify);
  const codeReview =
    f?.op === "action.approve" || (f?.op === "approval.approve" && !!f.type);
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
            {page < 4 && (
              <button
                className="primary"
                onClick={() =>
                  open({
                    op: ["add", "group", "action.save", "template.save"][page],
                    name: "",
                  })
                }
              >
                <Plus />
                {
                  [
                    titles.add,
                    titles.group,
                    t("New action"),
                    t("New template"),
                  ][page]
                }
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
                      {c.tags?.map((x) => (
                        <span key={x}>#{x} </span>
                      ))}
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
          {page === 7 && (
            <>
              <p className="page-intro">
                {t(
                  "Approving an action authorizes that version. Both approval modes for key use require a fresh ticket for every run. Tickets expire after 15 minutes.",
                )}
              </p>
              <div className="ticket-tabs">
                <button
                  aria-pressed={!history}
                  onClick={() => setHistory(false)}
                >
                  {t("Awaiting approval")} · {pending.length}
                </button>
                <button aria-pressed={history} onClick={() => setHistory(true)}>
                  {t("Expired")} · {past.length}
                </button>
              </div>
              {history && (
                <p className="page-intro">
                  {t(
                    "The last 128 expired tickets are read-only. Submit a new request to continue.",
                  )}
                </p>
              )}
              {!(history ? past : pending).length && (
                <article>
                  {history
                    ? t("No expired tickets.")
                    : t("No actions awaiting review.")}
                </article>
              )}
              {(history ? past : pending).map((r) => (
                <article className="ticket" key={r.id}>
                  <div className="row">
                    <Inbox />
                    <h3>
                      {r.op === "role.add" ? t("Request a new role") : r.name}
                    </h3>
                    <em className={history ? "disabled" : "manual"}>
                      {history ? t("Expired") : t("Awaiting approval")}
                    </em>
                  </div>
                  {ticketLabel(r)}
                  <code>
                    {t("Ticket")} · {r.id}
                  </code>
                  {!history && (
                    <div className="buttons">
                      <button disabled={busy} onClick={() => reviewTicket(r)}>
                        {t("Review")}
                      </button>
                      <button
                        className="danger"
                        disabled={busy}
                        onClick={() =>
                          open({
                            name: r.name,
                            op: "approval.reject",
                            ticket: r,
                          })
                        }
                      >
                        {t("Reject")}
                      </button>
                    </div>
                  )}
                </article>
              ))}
            </>
          )}
          {page === 2 && (
            <>
              <p className="page-intro">
                {t(
                  "Start with a template or add YAML. Editing revokes approval.",
                )}
              </p>
              {actions.map(([name, b]) => {
                const ticket = pending.find(
                  (r) => r.op === "action.add" && r.name === name,
                );
                const lapsed = b.requested && !ticket;
                const info = v.details?.[name];
                return (
                  <article key={name} className="action-card">
                    <div className="row">
                      <Zap />
                      <h3>{name}</h3>
                      {ticket && remaining(ticket)}
                      <em className={b.approved ? "" : "manual"}>
                        {b.approved
                          ? b.rule
                            ? t("Policy · ") + b.rule
                            : t("Approved")
                          : b.requested
                            ? lapsed
                              ? t("Expired")
                              : t("Awaiting approval")
                            : t("Draft")}
                      </em>
                    </div>
                    {info && (
                      <ActionSummary
                        lang={lang}
                        source={b.source}
                        item={info}
                      />
                    )}
                    <div className="buttons">
                      {btn("action.save", name, t("Edit"), undefined, b.source)}
                      {b.approved ? (
                        <>
                          {btn("run", name, t("Run"))}
                          {btn("action.disable", name, t("Disable"))}
                        </>
                      ) : lapsed ? (
                        <p>
                          {t(
                            "Request expired. Submit again or save a new draft.",
                          )}
                        </p>
                      ) : ticket ? (
                        <button
                          disabled={busy}
                          onClick={() => reviewTicket(ticket)}
                        >
                          {t("Review")}
                        </button>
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
                );
              })}
            </>
          )}
          {page === 3 && (
            <Templates
              lang={lang}
              templates={templates}
              busy={busy}
              edit={(name, item) =>
                void perform(async () =>
                  open({
                    name,
                    op: "template.save",
                    digest: item.digest,
                    ...(await request("action.parts", { source: item.source })),
                  }),
                )
              }
              remove={(name, item) =>
                open({
                  name,
                  op: "template.delete",
                  builtin: item.builtin,
                  digest: item.digest,
                })
              }
              button={(k, s) =>
                btn("action.save", k, t("Use template"), undefined, s)
              }
            />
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
              <article className="verification">
                <div className="row">
                  <ShieldCheck />
                  <h3>{t("Verify each dashboard change")}</h3>
                  <button
                    role="switch"
                    aria-checked={!!v.uiVerify}
                    aria-label={t("Verify each dashboard change")}
                    onClick={() => open({ op: "ui.verification", name: "" })}
                  >
                    <span />
                  </button>
                </div>
                <p>
                  {t(
                    "Require the vault password for dashboard changes, runs and manual reveals. Each role’s approval mode takes precedence when approving tickets. Changing this switch always requires the password.",
                  )}
                </p>
              </article>
              <AccessSettings
                verify={!!v.uiVerify}
                lang={lang}
                request={request}
                onExpired={clear}
                onSaved={() => void perform(load)}
                onDirty={setDirtyAccess}
                newRole={newRole}
                onNewRole={setNewRole}
              />
              <article>
                <h3>
                  {v.system
                    ? t("System keyring configured")
                    : t("Password unlock")}
                </h3>
                <p>
                  {t(
                    "Sign-in lasts up to 24 hours in this browser. Lock before leaving this device.",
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
            aria-labelledby="dialog-title"
            autoComplete="off"
          >
            <div className="row">
              <h2 id="dialog-title">
                {f.op === "template.save"
                  ? f.name
                    ? t("Edit template")
                    : t("New template")
                  : titles[f.op]}
              </h2>
              <button
                type="button"
                aria-label={t("Close")}
                disabled={busy}
                onClick={close}
              >
                <X />
              </button>
            </div>
            {["add", "group"].includes(f.op) ||
            (f.op === "template.save" && !f.name) ? (
              <label>
                {f.op === "template.save" ? t("Template name") : t("Name")}
                <input name="name" defaultValue={f.name} required />
              </label>
            ) : (
              f.op !== "action.save" && f.name && <h3>{f.name}</h3>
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
            {f.op === "template.delete" && (
              <p className="warning">
                {f.builtin
                  ? t(
                      "Discard your edits and restore the built-in template? Existing actions will not change.",
                    )
                  : t(
                      "Delete this template? Existing actions will not change.",
                    )}
              </p>
            )}
            {(f.op === "action.save" || f.op === "template.save") && (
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
                <DescriptionField
                  label={t("Description")}
                  source={f.source || ""}
                  change={(source) => modal({ ...f, source })}
                />
                <label>
                  {f.op === "template.save"
                    ? t(
                        "Use credential references only. Saving this template will not create or change an action.",
                      )
                    : t(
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
            {f.op === "ui.verification" && (
              <p className="warning">
                {t(
                  "With checks off, anyone using this signed-in browser can edit permissions and reveal manual credentials until the session ends.",
                )}
              </p>
            )}
            {f.ticket && f.op !== "result" && (
              <>
                {ticketLabel(f.ticket)}
                <code>
                  {t("System user ID")} (
                  {f.ticket.actor.id.startsWith("S-") ? "SID" : "UID"}) ·{" "}
                  {f.ticket.actor.id}
                  <br />
                  {t("Ticket")} · {f.ticket.id}
                </code>
                {f.op === "approval.approve" && !expired(f.ticket) && (
                  <>
                    <p className="warning">
                      {f.ticket.op === "key.use"
                        ? t("Authorize one run with these inputs.")
                        : f.ticket.op === "action.add"
                          ? t("Authorize future use of this version.")
                          : t("Approval applies this change immediately.")}
                    </p>
                    {f.ticket.setup && (
                      <p>
                        {t(
                          "The agent will receive the role name through this ticket. Check the ticket ID before approving.",
                        )}
                      </p>
                    )}
                    {f.enableAccess && (
                      <p className="warning">
                        {t(
                          "Keeping Add a key at Ask also enables it on the default role. Each addition requires your password.",
                        )}{" "}
                        {t(
                          "Enabling access rules disables anonymous requests while locked.",
                        )}{" "}
                        {t(
                          "Saving clears open tickets and revokes policy approvals. Manual approvals remain.",
                        )}
                      </p>
                    )}
                    {f.ticket.op === "role.add" && f.defaultGrants && (
                      <RoleRequestFields
                        ceiling={f.defaultGrants}
                        requester={
                          f.ticket.setup
                            ? f.defaultGrants
                            : (f.requesterGrants ?? {})
                        }
                        lang={lang}
                      />
                    )}
                    {f.inputs && <pre>{JSON.stringify(f.inputs, null, 2)}</pre>}
                    {f.ticket.ownerInput && (
                      <>
                        <p>
                          {t(
                            "Check the role and credential name. The agent receives the result, never these values.",
                          )}
                        </p>
                        {f.fields?.map((field, i) => (
                          <label key={field}>
                            <bdi>
                              {f.name} · {field}
                            </bdi>
                            <input
                              name={"secret" + i}
                              type="password"
                              autoComplete="new-password"
                              required
                            />
                          </label>
                        ))}
                      </>
                    )}
                    {f.fields && !f.ticket.ownerInput && (
                      <p>
                        {t("Fields")} · {f.fields.join(", ")}
                      </p>
                    )}
                    {f.itemInfo && !f.ticket.ownerInput && (
                      <pre>{JSON.stringify(f.itemInfo, null, 2)}</pre>
                    )}
                  </>
                )}
              </>
            )}
            {codeReview && (!f.ticket || !expired(f.ticket)) && (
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
                      {f.ticket
                        ? "keyper approvals approve " + f.ticket.id
                        : "keyper action approve " + f.name}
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
            ) : f.ticket && expired(f.ticket) ? (
              <p className="warning">
                {t("Request expired. Submit again or save a new draft.")}
              </p>
            ) : codeReview && f.type !== "http" ? null : (
              <>
                {requiresPassword && auth}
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
