import {
  defaults,
  resolveAccess,
  rights,
  self,
  type Actor,
  type Mode,
} from "./access.js";
import {
  approve,
  approved,
  matches,
  mutate,
  replaceAccess,
  requireCodeConfirmation,
  review,
} from "./catalog.js";
import { parse } from "./action.js";
import { check, digest, now, random, sha, stale, validName } from "./common.js";
import {
  record,
  item,
  type Decision,
  type Info,
  type Job,
  type State,
  type Ticket,
} from "./model.js";
export const same = (a: Actor, b: Actor) => a.id === b.id && a.role === b.role;
export function expire(s: State) {
  let expired = 0;
  for (const t of Object.values(s.tickets).reverse()) {
    const i = t.info;
    if (i.expires > now()) continue;
    if (
      i.status === "pending" ||
      (i.op === "key.use" && i.status === "approved")
    ) {
      i.status = "expired";
      delete t.values;
      delete t.item;
    }
    if (i.status !== "expired" || ++expired > 128) delete s.tickets[i.id];
  }
}
export function trace(s: State, i: Info, event: string, reviewer = "") {
  record(s, event, i.name, {
    operation: i.op,
    subject: i.actor.id,
    role: i.actor.role || "",
    request: i.id,
    digest: i.snapshot,
    reviewer,
  });
}
function snapshot(s: State, t: Ticket) {
  const { op, name } = t.info;
  let value: unknown;
  if (op === "role.add") {
    check(!s.access || s.access.default);
    value = s.access?.default || defaults;
  } else if (op === "key.use" || op.startsWith("action.")) {
    const b = s.actions[name];
    check(b, stale);
    const a = parse(b.source);
    if (op === "key.use")
      check(approved(s, name), "action not approved or changed");
    value = [b, s.items[a.credential]?.updated, t.values];
  } else {
    const c = s.items[name];
    check(
      op === "key.add" ? !c : c?.mode === "managed",
      "expected a new or existing managed credential for this operation",
    );
    // No secret value or hash of a replacement appears on a ticket.
    value = [c?.updated, t.item];
  }
  return digest([op, name, value]);
}
export function queue(
  s: State,
  actor: Actor,
  op: string,
  j: Job,
  mode?: Mode,
  id = random(12),
  expires = now() + 900,
): Decision {
  const name = op === "role.add" ? "" : validName(j.name || "");
  const info: Info = {
    id,
    actor,
    op,
    name,
    status: "pending",
    mode,
    expires,
    snapshot: "",
    setup: j.op === "role.setup",
    ownerInput: j.op === "credential.setup",
  };
  const t: Ticket = {
    info,
    values: j.values,
    item: j.item ? item.parse(j.item) : undefined,
  };
  info.snapshot = snapshot(s, t);
  if (op === "action.add") {
    const prev = Object.values(s.tickets).find(
      (t) => t.info.snapshot === info.snapshot && t.info.status === "pending",
    );
    if (prev)
      return {
        name,
        status: "pending",
        ticket: same(prev.info.actor, actor) ? prev.info.id : undefined,
        digest: info.snapshot,
      };
  }
  check(
    !s.tickets[id] && expires > now() && Object.keys(s.tickets).length < 384,
    "approval queue full",
  );
  s.tickets[id] = t;
  trace(s, info, "approval.pending");
  return { name, status: "pending", ticket: id, digest: info.snapshot };
}
export function propose(s: State, actor: Actor, source: string): Decision {
  const mode = rights(s.access, actor).permissions["action.add"];
  check(mode !== "deny");
  const a = parse(source),
    name = a.name,
    b = s.actions[name];
  check(
    !b || b.source === source,
    "action already exists; choose another name",
  );
  if (b && approved(s, name))
    return { name, status: "approved", digest: b.approved!, rule: b.rule };
  if (!b) {
    const rule =
      (!s.access || mode === "allow") &&
      Object.keys(s.policies)
        .sort()
        .find((k) => matches(s.policies[k], a));
    if (rule) {
      const r = review(s, name, source);
      s.actions[name] = {
        source,
        approved: r.digest,
        rule,
        revision: r.updated,
      };
      record(s, "action.approved.policy", name, {
        rule,
        digest: r.digest,
        subject: actor.id,
        role: actor.role || "",
      });
      return { status: "approved", name, digest: r.digest, rule };
    }
    s.actions[name] = { source, requested: true };
    record(s, "action.request.pending", name, {
      digest: sha(source),
      subject: actor.id,
      role: actor.role || "",
    });
  }
  if (!s.actions[name].requested)
    return { name, status: "pending", digest: sha(source) };
  return queue(
    s,
    actor,
    "action.add",
    { op: "action.request", name },
    s.access ? mode : undefined,
  );
}
export function inspect(s: State, id: string) {
  const t = s.tickets[id],
    i = t?.info;
  check(
    i?.status === "pending" &&
      i.expires > now() &&
      snapshot(s, t) === i.snapshot,
    stale,
  );
  const p = rights(s.access, i.actor).permissions;
  if (i.setup)
    check(
      i.actor.id === self &&
        !i.actor.role &&
        (!s.access ||
          (s.access.default &&
            [undefined, "ask"].includes(s.access.default["role.add"]))),
    );
  else check(p[i.op] !== "deny");
  return {
    ...i,
    ...(i.op === "role.add" && {
      defaultGrants: s.access?.default || { ...defaults, "key.add": "ask" },
      enableAccess: !s.access,
      requesterGrants: i.setup ? undefined : p,
    }),
    ...(["action.add", "key.use"].includes(i.op) && {
      review: review(s, i.name),
    }),
    ...(i.op === "key.use" && { inputs: t.values || {} }),
    ...(t.item && {
      item: t.item,
      fields: i.ownerInput ? t.item.fields : Object.keys(t.values || {}).sort(),
    }),
  };
}
export type Authority = {
  owner: boolean;
  verified: boolean;
  browser: boolean;
  terminal: boolean;
  who: string;
};
function finish(s: State, t: Ticket, status: string, who: string) {
  t.info.status = status;
  delete t.values;
  delete t.item;
  trace(s, t.info, "approval." + status, who);
  return t.info;
}
export function decide(s: State, j: Job, key: Buffer, auth: Authority) {
  const t = s.tickets[j.ticket || ""],
    i = t?.info;
  check(i?.status === "pending" && i.expires > now(), stale);
  check(auth.owner || auth.who !== i.actor.id);
  if (j.op === "approval.reject") {
    if (
      i.op === "action.add" &&
      s.actions[i.name]?.requested &&
      snapshot(s, t) === i.snapshot
    )
      delete s.actions[i.name];
    return finish(s, t, "rejected", auth.who);
  }
  check(j.op === "approval.approve" && i.snapshot === j.updated, stale);
  const view = inspect(s, i.id);
  if (i.mode === "ask")
    check(
      auth.owner && auth.verified,
      "this approval requires the owner's vault password",
    );
  if (i.op === "role.add") {
    check(auth.owner && auth.verified && (!auth.browser || j.confirmIncrease));
    const name = validName(j.name || "");
    if (!s.access && i.setup) {
      const pending = s.tickets;
      replaceAccess(
        s,
        resolveAccess({
          default: {
            ...defaults,
            ...(j.roleGrants?.["key.add"] === "ask" && { "key.add": "ask" }),
          },
        }),
      );
      s.tickets = Object.fromEntries(
        Object.entries(pending).filter(([, v]) => v.info.setup),
      );
    }
    const c = s.access;
    check(
      c?.default &&
        !Object.hasOwn(c.roles, name) &&
        name.toLowerCase() !== "default",
      "choose a unique name",
    );
    s.access = resolveAccess({
      default: c.default,
      roles: { ...c.roles, [name]: j.roleGrants ?? c.default },
    });
    i.createdRole = name;
    i.name = name;
  } else if (i.ownerInput) {
    check(
      auth.owner &&
        auth.browser &&
        t.item &&
        j.values &&
        Object.keys(j.values).length === t.item.fields.length &&
        t.item.fields.every((k) => j.values![k]),
    );
    mutate(s, { op: "add", name: i.name, item: t.item, values: j.values }, key);
  } else if (view.review) {
    check(view.review.digest === j.digest, stale);
    if (i.op === "action.add")
      approve(
        s,
        { ...j, name: i.name, updated: view.review.updated },
        auth.terminal,
      );
    else requireCodeConfirmation(view.review, j, i.name, auth.terminal);
  } else
    mutate(s, { op: i.op, name: i.name, item: t.item, values: t.values }, key);
  return finish(s, t, "approved", auth.who);
}
export function consume(s: State, actor: Actor, j: Job) {
  const t = s.tickets[j.ticket || ""],
    i = t?.info;
  check(
    i?.op === "key.use" &&
      i.name === j.name &&
      same(actor, i.actor) &&
      i.status === "approved" &&
      i.expires > now() &&
      snapshot(s, { info: i, values: j.values || {} }) === i.snapshot,
    stale,
  );
  finish(s, t, "consumed", "");
}
