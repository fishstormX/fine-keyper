import { useEffect, useRef, useState } from "react";
import {
  Check,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
  UsersRound,
} from "lucide-react";
import { displayError, translate } from "./i18n";
import "./access.css";

export const operations = {
  "key.use": "Use a key",
  "action.add": "Add an action",
  "action.disable": "Revoke action approval",
  "action.delete": "Delete an action",
  "key.add": "Add a key",
  "key.update": "Replace a key",
  "key.enable": "Enable a key",
  "key.disable": "Disable a key",
  "key.delete": "Delete a key",
  "role.add": "Request a new role",
} as const;
const levels = ["deny", "ask", "ask_no_password", "allow"] as const;
export const modeLabels = {
  deny: "Deny",
  ask: "Ask for approval",
  ask_no_password: "Passwordless approval",
  allow: "No extra approval",
} as const;
const modeDescriptions = {
  deny: "This role cannot perform this operation.",
  ask: "Approve each request with the vault password. Each approval is valid once.",
  ask_no_password:
    "Confirm each request without entering the vault password. Each approval is valid once.",
  allow: "This role can proceed without a separate permission prompt.",
} as const;
export type Mode = (typeof levels)[number];
type Op = keyof typeof operations;
const ops = Object.keys(operations) as Op[];
export type Grants = Partial<Record<Op, Mode>>;
type Config = { default: Grants; roles: Record<string, Grants> };
type View = {
  version: string;
  pending: number;
  revoked: number;
  access: Config | null;
  suggested?: Config;
};
type Props = {
  verify: boolean;
  lang: Parameters<typeof translate>[0];
  request: (op: string, data?: object) => Promise<any>;
  onExpired: () => void;
  onSaved: () => void;
  onDirty: (dirty: boolean) => void;
  newRole: boolean;
  onNewRole: (adding: boolean) => void;
};
const builtIn: Config = {
  default: { "action.add": "ask_no_password", "key.use": "allow" },
  roles: {},
};
function choices(op: Op): readonly Mode[] {
  return op === "role.add" ? ["deny", "ask"] : levels;
}
function higher(mode: Mode, ceiling: Mode = "deny") {
  return levels.indexOf(mode) > levels.indexOf(ceiling);
}
export function RoleRequestFields({
  ceiling,
  requester,
  lang,
}: {
  ceiling: Grants;
  requester: Grants;
  lang: Props["lang"];
}) {
  const t = translate(lang);
  const [selected, select] = useState(ceiling);
  const [confirmed, confirm] = useState(false);
  const extra = ops.filter((op) =>
    higher(selected[op] ?? "deny", requester[op]),
  );
  return (
    <>
      <label>
        {t("Role name")}
        <input
          name="name"
          onChange={() => confirm(false)}
          required
          autoComplete="off"
          maxLength={64}
          pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}"
          placeholder="claude"
        />
      </label>
      <p>
        {t(
          "The new role starts with default permissions. You can reduce them before approval.",
        )}
      </p>
      <div className="role-grants">
        {ops.map((op) => (
          <label key={op}>
            {t(operations[op])}
            <select
              name={op}
              value={selected[op] ?? "deny"}
              onChange={(event) => {
                select({ ...selected, [op]: event.target.value as Mode });
                confirm(false);
              }}
            >
              {choices(op)
                .filter((level) => !higher(level, ceiling[op]))
                .map((level) => (
                  <option key={level} value={level}>
                    {t(modeLabels[level])}
                  </option>
                ))}
            </select>
          </label>
        ))}
      </div>
      <p className="warning">
        {t(
          "Role names are public. Any program running under this local account can select any role.",
        )}
      </p>
      {extra.length > 0 && (
        <div className="grant-warning" role="status">
          <strong>{t("More access than the requesting role")}</strong>
          {extra.map((op) => (
            <div key={op}>
              {t(operations[op])} · {t(modeLabels[requester[op] ?? "deny"])} →{" "}
              {t(modeLabels[selected[op] ?? "deny"])}
            </div>
          ))}
        </div>
      )}
      <label className="consent">
        <input
          type="checkbox"
          required
          name="confirmIncrease"
          checked={confirmed}
          onChange={(event) => confirm(event.target.checked)}
        />
        {t("I have reviewed and approve these permissions.")}
      </label>
    </>
  );
}
function config(view: View): Config {
  const c = view.suggested ?? view.access;
  if (!c) return builtIn;
  return {
    default: c.default,
    roles: Object.fromEntries(
      Object.entries(c.roles ?? {}).map(([name, g]) => [name, g ?? {}]),
    ),
  };
}
function summarize(
  before: Config,
  after: Config,
  t: ReturnType<typeof translate>,
) {
  const changes: { text: string; increase?: boolean }[] = [];
  for (const name of new Set([
    "",
    ...Object.keys(before.roles),
    ...Object.keys(after.roles),
  ])) {
    const label = name ? t("Role") + " · " + name : t("Default role");
    if (name && !Object.hasOwn(after.roles, name)) {
      changes.push({ text: "− " + label });
      continue;
    }
    const fresh = !!name && !Object.hasOwn(before.roles, name);
    if (fresh) changes.push({ text: "+ " + label });
    const old: Grants = fresh ? {} : name ? before.roles[name] : before.default;
    const next = name ? after.roles[name] : after.default;
    for (const op of ops) {
      const a = old[op] ?? "deny",
        b = next[op] ?? "deny";
      if (a !== b)
        changes.push({
          increase: higher(b, a),
          text:
            label +
            " · " +
            t(operations[op]) +
            "  " +
            t(modeLabels[a]) +
            " → " +
            t(modeLabels[b]),
        });
    }
  }
  return changes;
}
export function AccessSettings({
  verify,
  lang,
  request,
  onExpired,
  onSaved,
  onDirty,
  newRole,
  onNewRole,
}: Props) {
  const t = translate(lang);
  const [view, setView] = useState<View>();
  const [draft, setDraft] = useState<Config>();
  const [name, setName] = useState("");
  const [adding, setAdding] = useState(false);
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
  function pick(role: string) {
    setName(role);
    setAdding(false);
    setError("");
  }
  function install(data: View) {
    const next = config(data);
    setView(data);
    setDraft(next);
    pick(Object.hasOwn(next.roles, name) ? name : "");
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
  useEffect(() => {
    if (newRole && draft) {
      setAdding(true);
      onNewRole(false);
    }
  }, [newRole, draft, onNewRole]);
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
  const grants = name ? draft.roles[name] : draft.default;
  const reviewChanges =
    review && !review.access
      ? summarize(config(view), builtIn, t)
      : view.suggested
        ? summarize({ default: {}, roles: {} }, draft, t)
        : changes;
  const increases = reviewChanges.some((change) => change.increase);
  function edit(next: Config) {
    setDraft(next);
    setSaved(false);
    setError("");
  }
  function setMode(op: Op, mode: Mode) {
    const updated = { ...grants, [op]: mode };
    if (name) {
      if (!higher(mode, draft!.default[op]))
        edit({ ...draft!, roles: { ...draft!.roles, [name]: updated } });
      return;
    }
    const roles = { ...draft!.roles };
    for (const [role, grant] of Object.entries(roles)) {
      if (higher(grant[op] ?? "deny", mode))
        roles[role] = { ...grant, [op]: mode };
    }
    edit({ default: updated, roles });
  }
  const legacyWarning = view.suggested && (
    <p className="warning">
      {t(
        "Saving converts this account’s effective permissions to roles and removes other accounts and reviewers. Keep the current configuration for cross-account access.",
      )}
    </p>
  );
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
              "Default permissions limit every role. Lowering a limit also reduces existing roles. Raising it never increases them automatically.",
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
      {legacyWarning}
      <dl className="permission-guide">
        {levels.map((level) => (
          <div key={level} data-level={level}>
            <dt>{t(modeLabels[level])}</dt>
            <dd>{t(modeDescriptions[level])}</dd>
          </div>
        ))}
      </dl>
      <div className="access-layout" inert={busy}>
        <aside className="subjects">
          <div>
            <div className="subject-list-title">
              <strong>{t("Roles")}</strong>
              <button
                aria-label={t("Add role")}
                title={t("Add role")}
                onClick={() => {
                  setAdding(true);
                  setError("");
                }}
              >
                <Plus />
              </button>
            </div>
            {["", ...Object.keys(draft.roles)].map((n) => (
              <button
                key={n}
                aria-pressed={n === name}
                className="subject"
                onClick={() => pick(n)}
              >
                {n ? <UsersRound /> : <ShieldCheck />}
                <span>{n || t("Default role")}</span>
              </button>
            ))}
            {adding && (
              <form
                className="add-subject"
                onSubmit={(e) => {
                  e.preventDefault();
                  const role = String(
                    new FormData(e.currentTarget).get("subject") ?? "",
                  ).trim();
                  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(role)) {
                    setError(
                      "invalid name: use letters, digits, dot, underscore or dash (1-64)",
                    );
                    return;
                  }
                  if (
                    role.toLowerCase() === "default" ||
                    Object.hasOwn(draft.roles, role)
                  ) {
                    setError("choose a unique name");
                    return;
                  }
                  edit({
                    ...draft,
                    roles: { ...draft.roles, [role]: { ...draft.default } },
                  });
                  pick(role);
                }}
              >
                <label>
                  {t("Role name")}
                  <input
                    required
                    autoComplete="off"
                    autoFocus
                    maxLength={64}
                    placeholder="codex"
                    name="subject"
                  />
                </label>
                <div>
                  <button className="primary">{t("Add")}</button>
                  <button type="button" onClick={() => pick(name)}>
                    {t("Cancel")}
                  </button>
                </div>
                {warning}
              </form>
            )}
          </div>
        </aside>
        <div className="access-body">
          <div className="access-row">
            <h3>{name || t("Default role")}</h3>
            {name && (
              <button
                className="remove"
                onClick={() => {
                  const roles = { ...draft.roles };
                  delete roles[name];
                  edit({ ...draft, roles });
                  pick("");
                }}
              >
                <Trash2 />
                {t("Remove")}
              </button>
            )}
          </div>
          <div className="role-note">
            <p>
              {t(
                "Role names are public. Any program running under this local account can select any role.",
              )}
            </p>
            <code>
              keyper {name ? "--role " + name + " " : ""}permissions --json
            </code>
          </div>
          <div className="grant-table">
            {ops.map((op) => {
              const selected = grants[op] ?? "deny";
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
                    {choices(op).map((level) => (
                      <button
                        disabled={!!name && higher(level, draft.default[op])}
                        key={level}
                        aria-pressed={selected === level}
                        data-mode={level}
                        title={
                          name && higher(level, draft.default[op])
                            ? t("Exceeds the default role limit")
                            : t(modeDescriptions[level])
                        }
                        onClick={() => setMode(op, level)}
                      >
                        {t(modeLabels[level])}
                      </button>
                    ))}
                  </div>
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
            disabled={
              busy || adding || (!!view.access && !view.suggested && !dirty)
            }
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
              ) as HTMLInputElement | null;
              const password = field?.value;
              const confirmIncrease = new FormData(e.currentTarget).has(
                "confirmIncrease",
              );
              if (field) field.value = "";
              void transact(async () => {
                const result = await request(
                  review.access ? "access.apply" : "access.reset",
                  {
                    password,
                    confirmIncrease,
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
                {legacyWarning}
                {!view.access && (
                  <p>
                    {t(
                      "Enabling access rules disables anonymous requests while locked.",
                    )}
                  </p>
                )}
              </>
            ) : (
              <p>
                {t(
                  "Remove all roles and restore the original local permissions?",
                )}
              </p>
            )}
            {increases && (
              <strong className="grant-warning">
                {t(
                  "Permissions will increase. Check each highlighted change before saving.",
                )}
              </strong>
            )}
            <ul>
              {reviewChanges.map((change, i) => (
                <li key={i} className={change.increase ? "grant-warning" : ""}>
                  {change.increase && "↑ "}
                  {change.text}
                </li>
              ))}
            </ul>
            {increases && (
              <label className="consent">
                <input type="checkbox" required name="confirmIncrease" />
                {t("I have reviewed and approve these permissions.")}
              </label>
            )}
            <div className="warning">
              {t(
                "Saving clears open tickets and revokes policy approvals. Manual approvals remain.",
              )}{" "}
              <br />
              {t("Open tickets")} · {review.pending}　{t("Policy approvals")} ·{" "}
              {review.revoked}
            </div>
            {verify && (
              <label>
                {t("Vault password")}
                <input
                  type="password"
                  required
                  name="password"
                  autoComplete="off"
                />
              </label>
            )}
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
