import {
  parse,
  validate,
  fingerprint,
  describe,
  providers,
  compose,
  type Action,
} from "./action.js";
import { account, defaults, rights, self, type Access } from "./access.js";
import {
  check,
  stale,
  digest,
  sha,
  ok,
  fieldSchema,
  validName,
  badInput,
  invalid,
  now,
  random,
  errorText,
  type Fields,
} from "./common.js";
import {
  record,
  item,
  type Policy,
  type State,
  type Job,
  type Binding,
} from "./model.js";
import { open, seal } from "./vault.js";
export function checkPolicy(s: State, p: Policy) {
  validName(p.name);
  validName(p.credential);
  check(!s.policies[p.name], "rule name already used; choose a new name");
  check(
    /^[a-z0-9.-]+(:\d+)?$|^\[[0-9a-f:]+\](:\d+)?$/.test(p.host) &&
      new URL("https://" + p.host).hostname &&
      !p.host.endsWith(":0"),
    "supply an exact HTTPS host, optionally with port",
  );
  check(
    !p.path || (p.path.startsWith("/") && !/[?%#{}*\\\r\n]/.test(p.path)),
    "use an exact URL path",
  );
  check(
    ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(p.method),
    "specify an exact HTTP method",
  );
  check(
    ["authorization", "private-token", "x-api-key"].includes(p.header),
    "choose Authorization (Bearer), PRIVATE-TOKEN or X-API-Key",
  );
  const c = s.items[p.credential];
  check(
    c?.mode === "managed" && !c.disabled && c.fields.includes(p.field),
    "expected an enabled managed credential with the selected field",
  );
}
export function matches(p: Policy, a: Action) {
  if (
    p.disabled ||
    a.type !== "http" ||
    a.basic ||
    a.sign ||
    p.credential !== a.credential ||
    p.method !== a.method
  )
    return false;
  const u = new URL(a.url);
  if (
    a.url.split("/")[2].toLowerCase() !== p.host ||
    (p.path && p.path !== u.pathname)
  )
    return false;
  let found = false;
  for (const [key, value] of Object.entries(a.headers)) {
    if (key.toLowerCase() === p.header) {
      if (
        value !==
        (p.header === "authorization" ? "Bearer " : "") +
          "{{secret." +
          p.field +
          "}}"
      )
        return false;
      found = true;
    } else if (
      !["accept", "user-agent", "content-type"].includes(key.toLowerCase())
    )
      return false;
  }
  return found && JSON.stringify(a).split("{{secret.").length === 2;
}
export function disablePolicy(s: State, name: string) {
  check(s.policies[name], "unknown rule");
  s.policies[name].disabled = true;
  for (const [k, b] of Object.entries(s.actions))
    if (b.rule === name) s.actions[k] = { source: b.source };
  record(s, "policy.disable", name);
}
export function replaceAccess(s: State, access: Access | null) {
  s.access = access;
  s.tickets = {};
  for (const [k, b] of Object.entries(s.actions))
    if (b.requested || b.rule) s.actions[k] = { source: b.source };
  record(s, access ? "access.apply" : "access.reset", self);
}
export function accessView(s: State) {
  const access = s.access;
  let suggested;
  if (access?.users) {
    const effective = (role = "") => {
      try {
        const { "key.read": _, ...g } = rights(access, {
          id: self,
          role,
        }).permissions;
        return g;
      } catch {
        return {};
      }
    };
    suggested = {
      default: effective(),
      roles: Object.fromEntries(
        (access.users[access.ids[self]]?.roles || []).map((r) => [
          r,
          effective(r),
        ]),
      ),
    };
  }
  return {
    access,
    suggested,
    current: account(self),
    version: digest(access),
    pending: Object.values(s.tickets).filter(
      (t) =>
        t.info.status === "pending" ||
        (t.info.op === "key.use" && t.info.status === "approved"),
    ).length,
    revoked: Object.values(s.actions).filter((b) => b.rule).length,
  };
}
export function fields(
  s: State,
  name: string,
  mode: "managed" | "manual",
  key: Buffer,
) {
  const e = s.items[validName(name)];
  check(e && e.mode === mode && !e.disabled && key.length === 32);
  return open<Fields>(key, e.sealed, mode + ":" + name);
}
export function mutate(s: State, j: Job, key: Buffer) {
  const op = j.op.replace(/^key\./, ""),
    name = validName(j.name || "");
  const old = s.items[name];
  if (op === "group") {
    if (!s.groups.includes(name)) s.groups.push(name);
  } else if (op === "action.delete" || op === "action.disable") {
    check(s.actions[name], invalid);
    if (op === "action.delete") delete s.actions[name];
    else s.actions[name] = { source: s.actions[name].source };
    cancel(s, name);
  } else {
    if (op === "add" || op === "update") {
      const c = item.parse(j.item),
        values = j.values || {},
        names = Object.keys(values).sort();
      check(
        c.name === name && !!old === (op === "update"),
        "credential already exists or missing for update",
      );
      check(
        !old || old.mode === c.mode,
        "mode is immutable; delete and re-enter",
      );
      check(
        names.length &&
          names.every(
            (k) =>
              fieldSchema.safeParse(k).success &&
              typeof values[k] === "string" &&
              values[k],
          ),
        badInput,
      );
      if (!s.groups.includes(c.group)) s.groups.push(c.group);
      s.items[name] = {
        ...c,
        fields: names,
        updated: revision(),
        sealed: seal(key, values, c.mode + ":" + name),
      };
    } else {
      check(old, "credential not found");
      if (op === "delete") delete s.items[name];
      else {
        check(op === "enable" || op === "disable");
        old.disabled = op === "disable";
        old.updated = revision();
      }
    }
    if (old) {
      for (const p of Object.values(s.policies))
        if (p.credential === name && !p.disabled) disablePolicy(s, p.name);
      for (const [k, b] of Object.entries(s.actions))
        if (parse(b.source).credential === name)
          s.actions[k] = { source: b.source };
    }
  }
  record(s, op === "add" || op === "update" ? "saved" : j.op, name);
  return ok;
}
function revision() {
  return new Date()
    .toISOString()
    .replace(
      "Z",
      String(parseInt(random(3), 16) % 1000000).padStart(6, "0") + "Z",
    );
}
function cancel(s: State, name: string) {
  for (const { info } of Object.values(s.tickets))
    if (
      info.name === name &&
      info.op === "action.add" &&
      info.status === "pending"
    )
      info.status = "rejected";
}
export function review(
  s: State,
  name: string,
  source = s.actions[name]?.source,
) {
  const a = parse(source);
  check(a.name === name, invalid);
  const c = s.items[a.credential];
  check(
    c?.mode === "managed" && !c.disabled,
    "bind an enabled managed credential first",
  );
  validate(a, c.fields);
  return {
    source,
    type: a.type,
    inject: "inject" in a ? a.inject : [],
    updated: c.updated,
    digest: fingerprint(a, source),
  };
}
export function approved(s: State, name: string) {
  const b = s.actions[name];
  if (!b?.approved) return false;
  try {
    const r = review(s, name);
    return (
      b.approved === r.digest &&
      r.updated === b.revision &&
      (!b.rule || matches(s.policies[b.rule], parse(b.source)))
    );
  } catch {
    return false;
  }
}
export function requireCodeConfirmation(
  r: ReturnType<typeof review>,
  j: Job,
  name: string,
  terminal: boolean,
) {
  if (r.type !== "http")
    check(
      terminal && j.confirm === name,
      "type the exact action name to approve code",
    );
  if (r.inject.length)
    check(
      j.allowPlaintext,
      "explicit approval required for plaintext Python access",
    );
}
export function approve(s: State, j: Job, terminal: boolean) {
  const name = validName(j.name || ""),
    r = review(s, name);
  check(r.digest === j.digest && r.updated === j.updated, stale);
  requireCodeConfirmation(r, j, name, terminal);
  s.actions[name] = {
    source: r.source,
    approved: r.digest,
    revision: r.updated,
  };
  record(s, "action.approved.manual", name, { digest: r.digest });
  return ok;
}
export function save(s: State, source: string) {
  const { name } = parse(source);
  cancel(s, name);
  s.actions[name] = { source };
  record(s, "action.save", name);
  return ok;
}
export function catalog(
  s: State,
  system: boolean,
  owner: boolean,
  restricted = false,
) {
  const actions: Record<string, Binding> = {},
    details: Record<string, unknown> = {};
  for (const [name, b] of Object.entries(s.actions)) {
    actions[name] = approved(s, name)
      ? b
      : { source: b.source, requested: b.requested };
    if (owner) details[name] = describe(b.source);
  }
  const requests = Object.values(s.tickets)
    .map((t) => t.info)
    .filter((i) => ["pending", "expired"].includes(i.status));
  return {
    actions,
    system,
    groups: s.groups,
    credentials: Object.values(s.items)
      .map(({ sealed, ...item }) => item)
      .sort((a, b) => a.name.localeCompare(b.name)),
    ...(!restricted && { policies: s.policies, audit: s.audit }),
    ...(owner && {
      details,
      requests,
      uiVerify: s.uiVerify,
      accounts: Object.fromEntries(
        [...new Set(requests.map((i) => i.actor.id))].map((id) => [
          id,
          account(id),
        ]),
      ),
    }),
  };
}
export function templates(s: State) {
  return Object.fromEntries(
    Object.entries({ ...providers, ...s.templates }).map(([k, source]) => [
      k,
      {
        source,
        ...describe(source),
        builtin: !!providers[k],
        custom: !!s.templates[k],
        digest: sha(source),
      },
    ]),
  );
}
export function editTemplate(s: State, j: Job) {
  const k = validName(j.name || ""),
    current = s.templates[k] ?? providers[k];
  check(
    (j.digest || "") === (current ? sha(current) : ""),
    "Template already exists or changed. Choose another name or reopen the editor.",
  );
  if (j.op === "template.save")
    s.templates[k] = compose(j.source || "", j.script);
  else check(s.templates[k]);
  if (j.op === "template.delete" || s.templates[k] === providers[k])
    delete s.templates[k];
  record(s, j.op, k);
  return ok;
}
