import {
  rights,
  namedRoles,
  self,
  increases,
  resolveAccess,
  type Actor,
} from "./access.js";
import { parse, compose, split } from "./action.js";
import {
  approve,
  approved,
  accessView,
  catalog,
  fields,
  review,
  save,
  mutate,
  templates,
  editTemplate,
  replaceAccess,
} from "./catalog.js";
import {
  check,
  fail,
  badPassword,
  digest,
  locked,
  ok,
  sha,
  stale,
  validName,
  t,
} from "./common.js";
import {
  record,
  jobSchema,
  type Decision,
  type State,
  type Info,
  type Job,
} from "./model.js";
import {
  decide,
  queue,
  consume,
  expire,
  same,
  inspect,
  propose,
  type Authority,
} from "./tickets.js";
import { execute } from "./runner.js";
import { dialog, reviewDialog } from "./desktop.js";
import type { Vault } from "./vault.js";
export type Verify = () => Promise<boolean>;
export function transact<T>(
  v: Vault,
  key: Buffer,
  fn: (s: State) => T,
  owner = false,
) {
  return v.change(
    key,
    (s) => {
      expire(s);
      v.drain(s, (src) => {
        const { name } = parse(src);
        if (!s.actions[name]) {
          s.actions[name] = { source: src };
          record(s, "action.request.pending", name, { digest: sha(src) });
        }
      });
      return fn(s);
    },
    owner,
  );
}
export function approveByName(s: State, j: Job, key: Buffer, auth: Authority) {
  const name = validName(j.name || "");
  if (!s.actions[name]?.requested) return approve(s, j, auth.terminal);
  const ticket = Object.values(s.tickets).find(
    (t) =>
      t.info.name === name &&
      t.info.op === "action.add" &&
      t.info.status === "pending",
  );
  check(ticket && review(s, name).updated === j.updated, stale);
  return decide(
    s,
    {
      ...j,
      op: "approval.approve",
      ticket: ticket.info.id,
      updated: ticket.info.snapshot,
    },
    key,
    auth,
  );
}
export function ownerAction(
  s: State,
  j: Job,
  keys: Buffer,
  auth: Authority,
  system: boolean,
) {
  const key = keys.subarray(0, 32),
    id = j.ticket || "",
    name = j.name || "";
  const ticket = s.tickets[id];
  const read = [
    "list",
    "approval.show",
    "role.setup.open",
    "approval.status",
    "approval.list",
    "action.parts",
    "templates",
    "review",
    "access.show",
    "access.preview",
  ];
  if (
    auth.browser &&
    s.uiVerify &&
    !read.includes(j.op) &&
    !(j.op === "approval.approve" && ticket?.info.mode === "ask_no_password")
  )
    check(auth.verified, badPassword);
  switch (j.op) {
    case "list":
      return catalog(s, system, true);
    case "approval.list":
      return Object.values(s.tickets)
        .map((t) => t.info)
        .filter((i) => i.status === "pending");
    case "approval.show":
    case "role.setup.open":
      return inspect(s, id);
    case "approval.approve":
    case "approval.reject":
      check(ticket?.info.snapshot === j.updated, stale);
      return decide(s, j, key, auth);
    case "access.show":
      return accessView(s);
    case "access.preview":
    case "access.apply":
    case "access.reset": {
      const current = accessView(s);
      check(
        current.version === j.updated,
        "access settings changed; reload and review again",
      );
      const next = j.op === "access.reset" ? null : resolveAccess(j.access);
      if (j.op === "access.preview")
        return { ...current, access: next, version: digest(next) };
      check(
        next ? j.digest === digest(next) : j.confirm === "reset" && s.access,
        stale,
      );
      check(
        j.confirmIncrease || !increases(s.access, next),
        "Confirm the increased permissions before saving.",
      );
      replaceAccess(s, next);
      return accessView(s);
    }
    case "ui.verification":
      check(auth.verified && typeof j.verify === "boolean", badPassword);
      s.uiVerify = j.verify;
      record(s, j.op, "dashboard");
      return { uiVerify: s.uiVerify };
    case "action.parts":
      return split(j.source || "");
    case "action.save":
      return save(s, compose(j.source || "", j.script));
    case "action.approve":
      return approveByName(s, j, key, auth);
    case "review":
      return review(s, validName(name));
    case "templates":
      return templates(s);
    case "template.save":
    case "template.delete":
      return editTemplate(s, j);
    case "get":
      check(auth.browser);
      return fields(s, name, "manual", keys.subarray(32));
    case "add":
    case "update":
    case "delete":
    case "group":
    case "disable":
    case "enable":
    case "action.disable":
    case "action.delete":
      return mutate(s, j, j.item?.mode === "manual" ? keys.subarray(32) : key);
    default:
      return fail("unsupported operation");
  }
}
export function pendingStep(i: Info): Decision {
  const d: Decision = {
    name: i.name,
    ticket: i.id,
    digest: i.snapshot,
    status: i.status,
  };
  if (i.ownerInput) d.next = "owner_credential_input";
  if (i.op === "role.add")
    d.next = i.setup ? "owner_role_setup" : "owner_role_review";
  return d;
}
export async function prompt(
  v: Vault,
  key: Buffer,
  j: Job,
  d: Decision,
  actor: Actor,
  verify?: Verify,
  recover = false,
  show = dialog,
) {
  const id = d.ticket;
  if (!id || !v.claim(id)) return d;
  try {
    const view = transact(v, key, (s) => {
      const i = s.tickets[id]?.info;
      check(
        i?.status === "pending" && (recover || same(i.actor, actor)),
        stale,
      );
      const r = rights(s.access, i.actor);
      if (
        !recover &&
        (r.reviewer ||
          s.access?.users?.[s.access.ids[self]]?.reviewer ||
          (i.mode === "allow" && j.op !== "approval.prompt"))
      )
        return;
      if (!["action.add", "key.use"].includes(i.op)) return;
      try {
        return inspect(s, id);
      } catch {
        return;
      }
    });
    const fallback = () => {
      if (
        (j.op === "approval.prompt" ||
          j.op === "action.request" ||
          j.op === "run") &&
        !d.next
      )
        d.next = view?.review?.inject.length
          ? "owner_plaintext_confirmation"
          : "owner_confirmation";
      return d;
    };
    if (!view || !view.review || j.noPopup || (j.checkSource && !verify))
      return fallback();
    const q = reviewDialog(view);
    if (!q) return fallback();
    const deadline = Math.min(
      view.expires * 1000,
      Date.now() + Math.min(j.promptSeconds || 120, 120) * 1000,
    );
    const result = await show(q, deadline);
    if (!result) return fallback();
    d.prompted = true;
    const yes = result.choice === "approve";
    if (!yes && result.choice !== "reject") return d;
    let verified = false;
    if (yes && view.mode === "ask") {
      const pw = await show(
        { prompt: t("Confirm approval · Vault password") + " · " + view.name },
        deadline,
      );
      if (pw?.choice !== "input" || !pw.values?.[0]) return d;
      v.keys(pw.values[0]).fill(0);
      verified = true;
    }
    if (yes && verify)
      check(
        await verify(),
        "source file changed during review; ticket " + id + " remains pending",
      );
    if (Date.now() >= deadline) return d;
    transact(v, key, (s) =>
      decide(
        s,
        {
          op: yes ? "approval.approve" : "approval.reject",
          ticket: id,
          updated: view.snapshot,
          digest: view.review!.digest,
        },
        key,
        { owner: true, verified, terminal: false, browser: false, who: self },
      ),
    );
    check(yes, "approval rejected (ticket " + id + ")");
    d.status = "approved";
    return d;
  } finally {
    v.release(id);
  }
}
// The caller identity comes only from the host or an authenticated peer.
// No wire field can elevate a client to browser or owner privileges.
export async function client(
  v: Vault,
  key: Buffer,
  input: Job,
  id = self,
  verify?: Verify,
): Promise<unknown> {
  const j = jobSchema.parse(input);
  check(!j.password);
  const actor: Actor = { id, role: j.role },
    name = j.name;
  let run: (() => Promise<unknown>) | undefined, proposal: Decision | undefined;
  const result = transact(v, key, (s) => {
    if (j.op === "ready") return true;
    if (j.op === "roles") {
      check(!j.role);
      return namedRoles(s.access, id);
    }
    const r = rights(s.access, actor),
      p = r.permissions;
    const ticket = s.tickets[j.ticket || ""];
    switch (j.op) {
      case "approval.revision":
        check(r.reviewer);
        return v.meta?.rev;
      case "permissions":
        return r;
      case "list":
        return catalog(s, !!v.meta?.system, false, r.configured && !r.reviewer);
      case "approval.status":
        check(ticket && (same(ticket.info.actor, actor) || r.reviewer), stale);
        return ticket.info;
      case "approval.prompt":
        check(
          ticket &&
            same(ticket.info.actor, actor) &&
            ticket.info.status === "pending",
          stale,
        );
        proposal = pendingStep(ticket.info);
        return;
      case "approval.list":
      case "approval.show":
      case "approval.approve":
      case "approval.reject":
        check(r.reviewer);
        return ownerAction(
          s,
          j,
          key,
          {
            owner: false,
            browser: false,
            terminal: true,
            verified: false,
            who: id,
          },
          false,
        );
      case "credential.setup": {
        const fields = j.item?.fields;
        check(
          p["key.add"] !== "deny" &&
            fields?.length &&
            fields.length <= 16 &&
            new Set(fields).size === fields.length &&
            !j.values,
        );
        return queue(
          s,
          actor,
          "key.add",
          { op: j.op, name, item: { name, fields } },
          p["key.add"],
        );
      }
      case "role.request":
        check(p["role.add"] === "ask" && !name && !j.roleGrants);
        return queue(s, actor, "role.add", { op: j.op }, "ask");
      case "action.request":
        proposal = propose(s, actor, j.source || "");
        return;
    }
    const op = j.op === "run" ? "key.use" : j.op;
    check(
      [
        "key.add",
        "key.update",
        "key.delete",
        "key.enable",
        "key.disable",
        "action.disable",
        "action.delete",
        "key.use",
      ].includes(op) &&
        p[op] &&
        p[op] !== "deny",
    );
    validName(name);
    if (op === "key.add" || op === "key.update") {
      check(
        j.item?.name === name &&
          j.item.mode === "managed" &&
          j.values &&
          Object.keys(j.values).length &&
          Object.values(j.values).every(Boolean),
      );
      j.item.disabled = s.items[name]?.disabled || false;
    } else if (op !== "key.use") {
      delete j.item;
      delete j.values;
    }
    if (op === "key.use") {
      check(j.op === "run");
      j.values ??= {};
    }
    if (j.ticket) {
      check(op === "key.use" && p[op] !== "allow", stale);
      consume(s, actor, j);
    } else if (p[op] !== "allow") {
      const d = queue(s, actor, op, j, p[op]);
      if (op === "key.use") proposal = d;
      return d;
    }
    if (op !== "key.use") {
      check(
        op.startsWith("action.") ||
          op === "key.add" ||
          s.items[name]?.mode === "managed",
      );
      mutate(s, j, key);
      record(s, "access.allowed", name, {
        subject: id,
        role: actor.role || "",
        operation: op,
      });
      return ok;
    }
    check(approved(s, name), "action not approved or changed");
    const a = parse(s.actions[name].source),
      data = fields(s, a.credential, "managed", key);
    run = async () => execute(a, data, j.values!);
  });
  if (run) {
    check(!v.meta?.locked, locked);
    let status = "run.failed";
    try {
      const out = await run();
      status = "run.ok";
      return out;
    } finally {
      try {
        v.change(
          key,
          (s) =>
            record(s, status, name, { subject: id, role: actor.role || "" }),
          true,
        );
      } catch {
        fail("action completed but audit failed; do not repeat blindly");
      }
    }
  }
  if (!proposal || proposal.status !== "pending" || !proposal.ticket)
    return proposal ?? result;
  const d = await prompt(v, key, j, proposal, actor, verify);
  if (j.op === "run" && d.status === "approved")
    return client(v, key, { ...j, ticket: d.ticket }, id);
  return d;
}
