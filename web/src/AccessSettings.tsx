import { useEffect, useRef, useState } from "react";
import {
  Check,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
  UserRound,
  UsersRound,
} from "lucide-react";
import { displayError, translate } from "./i18n";
import "./access.css";

const operations = {
  "key.use": "Use a key",
  "action.add": "Add an action",
  "action.disable": "Revoke action approval",
  "action.delete": "Delete an action",
  "key.add": "Add a key",
  "key.update": "Replace a key",
  "key.enable": "Enable a key",
  "key.disable": "Disable a key",
  "key.delete": "Delete a key",
} as const;
const levels = ["deny", "ask", "allow"] as const;
const modeLabels = {
  deny: "Deny",
  ask: "Ask for approval",
  allow: "No extra approval",
} as const;
type Mode = (typeof levels)[number];
type Op = keyof typeof operations;
const ops = Object.keys(operations) as Op[];
type Grants = Partial<Record<Op, Mode>>;
type Account = {
  permissions: Grants;
  roles: string[];
  require_role: boolean;
  reviewer: boolean;
};
type Config = { users: Record<string, Account>; roles: Record<string, Grants> };
type View = {
  version: string;
  current: string;
  pending: number;
  revoked: number;
  access: (Config & { ids: Record<string, string> }) | null;
};
type Subject = "users" | "roles";
type Props = {
  lang: Parameters<typeof translate>[0];
  request: (op: string, data?: object) => Promise<any>;
  onExpired: () => void;
  onSaved: () => void;
  onDirty: (dirty: boolean) => void;
};
const account = (): Account => ({
  permissions: {},
  roles: [],
  require_role: false,
  reviewer: false,
});
function config(view: View): Config {
  const data = view.access;
  if (!data)
    return {
      users: {
        self: {
          ...account(),
          permissions: { "action.add": "ask", "key.use": "allow" },
        },
      },
      roles: {},
    };
  return {
    users: Object.fromEntries(
      Object.entries(data.users).map(([name, u]) => [
        name,
        {
          ...account(),
          ...u,
          permissions: u.permissions ?? {},
          roles: u.roles ?? [],
        },
      ]),
    ),
    roles: Object.fromEntries(
      Object.entries(data.roles ?? {}).map(([name, g]) => [name, g ?? {}]),
    ),
  };
}
function effective(a: Mode, b: Mode): Mode {
  return levels[Math.min(levels.indexOf(a), levels.indexOf(b))];
}
function summarize(
  before: Config,
  after: Config,
  t: ReturnType<typeof translate>,
) {
  const changes: string[] = [];
  for (const kind of ["users", "roles"] as const) {
    for (const name of new Set([
      ...Object.keys(before[kind]),
      ...Object.keys(after[kind]),
    ])) {
      const subject =
        (kind === "roles" ? t("Role") : t("System user")) + " · " + name;
      if (!Object.hasOwn(after[kind], name)) {
        changes.push("− " + subject);
        continue;
      }
      const added = !Object.hasOwn(before[kind], name);
      if (added) changes.push("+ " + subject);
      if (kind === "users") {
        const prev = added ? account() : before.users[name],
          next = after.users[name];
        for (const field of ["reviewer", "require_role"] as const) {
          if (prev[field] !== next[field])
            changes.push(
              subject +
                " · " +
                (field === "reviewer" ? t("Reviewer") : t("Require a role")) +
                " → " +
                (next[field] ? t("Enable") : t("Disable")),
            );
        }
        if ([...prev.roles].sort().join() !== [...next.roles].sort().join())
          changes.push(
            subject +
              " · " +
              t("Roles") +
              "  " +
              (prev.roles.join(", ") || "—") +
              " → " +
              (next.roles.join(", ") || "—"),
          );
      }
      const old: Grants = added
        ? {}
        : kind === "users"
          ? before.users[name].permissions
          : before.roles[name];
      const current =
        kind === "users" ? after.users[name].permissions : after.roles[name];
      for (const op of ops) {
        const from = old[op] ?? "deny",
          to = current[op] ?? "deny";
        if (from !== to)
          changes.push(
            subject +
              " · " +
              t(operations[op]) +
              "  " +
              t(modeLabels[from]) +
              " → " +
              t(modeLabels[to]),
          );
      }
    }
  }
  return changes;
}

export function AccessSettings({
  lang,
  request,
  onExpired,
  onSaved,
  onDirty,
}: Props) {
  const t = translate(lang);
  const [view, setView] = useState<View>();
  const [draft, setDraft] = useState<Config>();
  const [kind, setKind] = useState<Subject>("users");
  const [name, setName] = useState("");
  const [adding, setAdding] = useState<Subject>();
  const [peer, setPeer] = useState("");
  const [review, setReview] = useState<View>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const changes = view && draft ? summarize(config(view), draft, t) : [];
  const dirty = changes.length > 0;
  useEffect(() => {
    onDirty(dirty);
    return () => onDirty(false);
  }, [dirty, onDirty]);
  useEffect(() => {
    if (!dirty) return;
    const leaving = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = true;
    };
    window.addEventListener("beforeunload", leaving);
    return () => window.removeEventListener("beforeunload", leaving);
  }, [dirty]);
  useEffect(() => {
    if (review) dialog.current?.showModal();
    else dialog.current?.close();
  }, [review]);
  function pick(type: Subject, subject: string) {
    setKind(type);
    setName(subject);
    setPeer("");
    setAdding(undefined);
    setError("");
  }
  function install(data: View) {
    const next = config(data);
    setView(data);
    setDraft(next);
    if (Object.hasOwn(next[kind], name)) pick(kind, name);
    else pick("users", Object.keys(next.users)[0]);
  }
  async function transact(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      await fn();
    } catch (e) {
      const msg = (e as Error).message;
      if (msg === "authentication required" || msg.startsWith("vault locked"))
        onExpired();
      setError(msg);
    } finally {
      setBusy(false);
    }
  }
  function reload() {
    void transact(async () => install(await request("access.show")));
  }
  useEffect(() => {
    reload();
  }, []);
  const warning = error && (
    <p className="warning" role="alert">
      {displayError(lang, error)}
    </p>
  );
  if (!view || !draft)
    return (
      <article>
        {warning || t("Loading permissions…")}
        {error && <button onClick={reload}>{t("Refresh")}</button>}
      </article>
    );
  const isUser = kind === "users";
  const user = draft.users[name];
  const grants = isUser ? user.permissions : draft.roles[name];
  const users = Object.keys(draft.users);
  const roles = Object.keys(draft.roles);
  const assigned = isUser
    ? user.roles
    : users.filter((u) => draft.users[u].roles.includes(name));
  const preview = assigned.includes(peer) ? peer : assigned[0];
  const other: Grants | undefined = preview
    ? isUser
      ? draft.roles[preview]
      : draft.users[preview].permissions
    : undefined;
  const identity = Object.entries(view.access?.ids ?? {}).find(
    ([, n]) => n === name,
  )?.[0];
  const reviewChanges = view.access
    ? changes
    : summarize({ users: {}, roles: {} }, draft, t);
  function edit(next: Config) {
    setDraft(next);
    setSaved(false);
    setError("");
  }
  function updateUser(who: string, u: Account) {
    edit({ ...draft!, users: { ...draft!.users, [who]: u } });
  }
  function assign(who: string, role: string) {
    const u = draft!.users[who];
    const next = u.roles.includes(role)
      ? u.roles.filter((r) => r !== role)
      : [...u.roles, role];
    updateUser(who, { ...u, roles: next });
    setPeer(isUser ? role : who);
  }
  function remove() {
    const next = structuredClone(draft!);
    delete next[kind][name];
    if (!isUser)
      for (const u of Object.values(next.users))
        u.roles = u.roles.filter((r) => r !== name);
    edit(next);
    pick("users", Object.keys(next.users)[0]);
  }
  function setMode(op: Op, mode: Mode) {
    const g = { ...grants, [op]: mode };
    if (isUser) updateUser(name, { ...user, permissions: g });
    else edit({ ...draft!, roles: { ...draft!.roles, [name]: g } });
  }
  function showReview(reset: boolean) {
    void transact(async () => {
      if (reset) {
        const current: View = await request("access.show");
        if (current.version !== view!.version)
          throw Error("access settings changed; reload and review again");
        setReview({ ...current, access: null });
      } else {
        setReview(
          await request("access.preview", {
            access: draft,
            updated: view!.version,
          }),
        );
      }
    });
  }
  const invalid = users.some(
    (n) => draft.users[n].require_role && !draft.users[n].roles.length,
  );
  return (
    <div className="access">
      <div className="access-top">
        <div>
          <h2>
            <ShieldCheck />
            {t("Access & approvals")}
          </h2>
          <p>
            {t(
              "These rules apply to the entire vault. Unlisted users and permissions are denied when enabled.",
            )}
          </p>
        </div>
        <em className={dirty ? "manual" : view.access ? "" : "disabled"}>
          {dirty
            ? t("Unsaved changes")
            : view.access
              ? t("Configured")
              : t("Default access")}
        </em>
      </div>
      <div className="access-layout" inert={busy}>
        <aside className="subjects">
          {(["users", "roles"] as const).map((type) => (
            <div key={type}>
              <div className="subject-list-title">
                <strong>
                  {type === "users" ? t("System users") : t("Roles")}
                </strong>
                <button
                  title={type === "users" ? t("Add user") : t("Add role")}
                  aria-label={type === "users" ? t("Add user") : t("Add role")}
                  onClick={() => {
                    setAdding(type);
                    setError("");
                  }}
                >
                  <Plus />
                </button>
              </div>
              {Object.keys(draft[type]).map((n) => (
                <button
                  key={n}
                  className="subject"
                  aria-pressed={type === kind && n === name}
                  onClick={() => pick(type, n)}
                >
                  {type === "users" ? <UserRound /> : <UsersRound />}
                  <span>
                    {n}
                    {type === "users" && n === "self" && (
                      <small>{view.current}</small>
                    )}
                  </span>
                </button>
              ))}
              {adding === type ? (
                <form
                  className="add-subject"
                  key={type}
                  onSubmit={(e) => {
                    e.preventDefault();
                    const n = String(
                      new FormData(e.currentTarget).get("subject") || "",
                    ).trim();
                    if (!n || Object.hasOwn(draft[type], n)) {
                      setError("choose a unique name");
                      return;
                    }
                    if (
                      type === "roles" &&
                      !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(n)
                    ) {
                      setError(
                        "invalid name: use letters, digits, dot, underscore or dash (1-64)",
                      );
                      return;
                    }
                    if (type === "users") {
                      void transact(async () => {
                        // Resolve names while adding the account. Other unfinished role edits can wait for review.
                        const accounts = Object.fromEntries(
                          [...users, n].map((u) => [u, account()]),
                        );
                        await request("access.preview", {
                          access: { users: accounts },
                          updated: view.version,
                        });
                        updateUser(n, account());
                        pick(type, n);
                      });
                    } else {
                      edit({ ...draft, roles: { ...draft.roles, [n]: {} } });
                      pick(type, n);
                    }
                  }}
                >
                  <label>
                    {type === "users" ? t("OS account name") : t("Role name")}
                    <input
                      autoFocus
                      autoComplete="off"
                      required
                      name="subject"
                      maxLength={type === "users" ? 256 : 64}
                      placeholder={type === "users" ? "root" : "codex"}
                    />
                  </label>
                  <div>
                    <button className="primary">{t("Add")}</button>
                    <button
                      type="button"
                      onClick={() => {
                        setAdding(undefined);
                        setError("");
                      }}
                    >
                      {t("Cancel")}
                    </button>
                  </div>
                  {warning}
                </form>
              ) : (
                type === "roles" &&
                !roles.length && (
                  <p>
                    {t(
                      "Create a role for an agent, then assign it to a system user.",
                    )}
                  </p>
                )
              )}
            </div>
          ))}
        </aside>
        <div className="access-body">
          <div className="access-row">
            <div>
              <h3>{name}</h3>
              <p>
                {isUser ? t("System user") : t("Role")}
                {identity && isUser ? " · " + identity : ""}
              </p>
            </div>
            {(!isUser || users.length > 1) && (
              <button className="remove" onClick={remove}>
                <Trash2 />
                {t("Remove")}
              </button>
            )}
          </div>
          {!isUser && (
            <div className="role-note">
              <p>
                {t(
                  "A role is a public name. Anyone using an assigned account can select it.",
                )}
              </p>
              <code>keyper --role {name} permissions --json</code>
            </div>
          )}
          {(isUser ? roles.length > 0 : true) && (
            <div className="assignments">
              <b>{isUser ? t("Assigned roles") : t("Assigned users")}</b>
              {(isUser ? roles : users).map((n) => (
                <button
                  key={n}
                  aria-pressed={assigned.includes(n)}
                  onClick={() => (isUser ? assign(name, n) : assign(n, name))}
                >
                  {assigned.includes(n) ? <Check /> : <Plus />}
                  {n}
                </button>
              ))}
            </div>
          )}
          {isUser && (
            <div className="user-flags">
              <label>
                <input
                  type="checkbox"
                  checked={user.require_role}
                  disabled={
                    !user.require_role && (user.reviewer || !assigned.length)
                  }
                  onChange={(e) =>
                    updateUser(name, {
                      ...user,
                      require_role: e.target.checked,
                    })
                  }
                />
                {t("Require a role")}
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={user.reviewer}
                  disabled={user.require_role}
                  onChange={(e) =>
                    updateUser(name, { ...user, reviewer: e.target.checked })
                  }
                />
                {t("Reviewer")}
              </label>
              <p>
                {user.reviewer
                  ? t(
                      "A reviewer can approve other users’ requests, including code execution. Never assign this to an agent.",
                    )
                  : user.require_role
                    ? t("Calls without an assigned role are denied.")
                    : t(
                        "Without a role, the account uses its own permissions.",
                      )}
              </p>
            </div>
          )}
          {invalid && (
            <p className="warning">
              {t("Assign a role to every user who requires one.")}
            </p>
          )}
          {other && (
            <div className="preview-as">
              <label>
                {t("Effective access for")}
                <select
                  value={preview}
                  onChange={(e) => setPeer(e.target.value)}
                >
                  {assigned.map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
              <p>{t("The stricter of the account and role settings wins.")}</p>
            </div>
          )}
          {!other && !isUser && (
            <p className="warning">
              {t("Assign this role to a user before using it.")}
            </p>
          )}
          <div className="grant-table">
            {ops.map((op) => {
              const selected = grants[op] ?? "deny";
              const actual = other
                ? effective(selected, other[op] ?? "deny")
                : selected;
              return (
                <div className="grant-row" key={op} data-operation={op}>
                  <div className="grant-name">
                    <b>{t(operations[op])}</b>
                    <code>{op}</code>
                  </div>
                  <div
                    className="levels"
                    role="group"
                    aria-label={t(operations[op])}
                  >
                    {levels.map((level) => (
                      <button
                        key={level}
                        aria-pressed={selected === level}
                        data-mode={level}
                        onClick={() => setMode(op, level)}
                      >
                        {t(modeLabels[level])}
                      </button>
                    ))}
                  </div>
                  {other && (
                    <span className="actual" data-mode={actual}>
                      {t("Effective")} · {t(modeLabels[actual])}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
          <p className="fixed-rule">
            <Lock />
            {t(
              "Agents cannot read key values. New actions still need a matching policy or human approval.",
            )}
          </p>
        </div>
      </div>
      <div className="access-footer">
        {!adding && !review && warning}
        {saved && (
          <p role="status">
            <Check />
            {t("Access settings saved")}
          </p>
        )}
        <div className="access-row">
          {view.access && (
            <button disabled={busy} onClick={() => showReview(true)}>
              {t("Restore defaults")}
            </button>
          )}
          <button disabled={busy} onClick={reload}>
            {dirty ? t("Discard changes") : t("Refresh")}
          </button>
          <button
            className="primary"
            disabled={busy || !!adding || invalid || (!!view.access && !dirty)}
            onClick={() => showReview(false)}
          >
            {t("Review changes")}
          </button>
        </div>
      </div>
      <dialog
        className="access-confirm"
        ref={dialog}
        aria-label={t("Review changes")}
        onCancel={(e) => {
          if (busy) e.preventDefault();
          else {
            setReview(undefined);
            setError("");
          }
        }}
      >
        {review && (
          <form
            autoComplete="off"
            onSubmit={(e) => {
              e.preventDefault();
              const field = e.currentTarget.elements.namedItem(
                "password",
              ) as HTMLInputElement;
              const password = field.value;
              field.value = "";
              void transact(async () => {
                const result = await request(
                  review.access ? "access.apply" : "access.reset",
                  {
                    password,
                    updated: view.version,
                    ...(review.access
                      ? { access: draft, digest: review.version }
                      : { confirm: "reset" }),
                  },
                );
                install(result);
                setReview(undefined);
                setSaved(true);
                onSaved();
              });
            }}
          >
            <h2>
              {review.access ? t("Review changes") : t("Restore defaults")}
            </h2>
            {review.access ? (
              <>
                <p>
                  {t("Only these system users will have delegated access.")}
                </p>
                <div className="identities">
                  {Object.entries(review.access.ids).map(([id, n]) => (
                    <code key={id}>
                      {n} · {id}
                    </code>
                  ))}
                </div>
                {!view.access && (
                  <p>
                    {t(
                      "Enabling access rules disables anonymous requests while locked.",
                    )}
                  </p>
                )}
                <ul>
                  {reviewChanges.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              </>
            ) : (
              <p>
                {t(
                  "Remove all assignments and return to the default local account permissions?",
                )}
              </p>
            )}
            <div className="warning">
              {t(
                "Saving clears open tickets and revokes policy approvals. Manual approvals remain.",
              )}{" "}
              <br />
              {t("Open tickets")} · {review.pending}　{t("Policy approvals")} ·{" "}
              {review.revoked}
            </div>
            <label>
              {t("Vault password")}
              <input
                type="password"
                required
                name="password"
                autoComplete="off"
              />
            </label>
            {warning}
            <div className="access-row">
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setReview(undefined);
                  setError("");
                }}
              >
                {t("Cancel")}
              </button>
              <button className="primary" disabled={busy}>
                {review.access ? t("Apply permissions") : t("Restore defaults")}
              </button>
            </div>
          </form>
        )}
      </dialog>
    </div>
  );
}
