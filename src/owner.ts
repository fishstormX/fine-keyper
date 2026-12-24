import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { watch } from "node:fs/promises";
import { resolveAccess, self } from "./access.js";
import { compose, parse, providers } from "./action.js";
import {
  approve,
  approved,
  checkPolicy,
  disablePolicy,
  replaceAccess,
  review,
  save,
} from "./catalog.js";
import {
  check,
  digest,
  file,
  invalid,
  ok,
  stale,
  t,
  validName,
  win,
  yaml,
  type Fields,
} from "./common.js";
import { secret, terminal } from "./desktop.js";
import {
  approveByName,
  ownerAction,
  prompt,
  transact,
  pendingStep,
} from "./engine.js";
import {
  item,
  record,
  type Item,
  type Job,
  type State,
  type Info,
} from "./model.js";
import { type inspect } from "./tickets.js";
import type { Vault } from "./vault.js";
export type Options = {
  flags: Record<string, boolean>;
  args: Fields;
  tty: boolean;
  words: string[];
  wait: number;
};
export function source(fileName: string, script?: string) {
  return compose(file(fileName), script ? file(script) : undefined);
}
export async function fill(
  op: string,
  name: string,
  prev: Item | undefined,
  o: Options,
  owner: boolean,
): Promise<Job> {
  const a = o.args;
  check(op === "add" || prev, "credential not found");
  const fields = a.fields?.split(",") || prev?.fields || ["token"];
  const value = item.safeParse({
    ...prev,
    name,
    fields,
    mode: a.mode ?? prev?.mode,
    group: a.group ?? prev?.group,
    description: a.description ?? prev?.description,
    tags: a.tags?.split(",") ?? prev?.tags,
  });
  check(
    value.success && new Set(fields).size === fields.length,
    "invalid or empty field",
  );
  check(
    owner ||
      (value.data.mode === "managed" && (!prev || prev.mode === "managed")),
    "manual credentials require owner management",
  );
  const values: Fields = {};
  for (const k of fields)
    values[k] = await secret(
      "keyper " + op + " " + name + " · " + t("Credential value (%s)", k),
      o.tty,
    );
  return { op: owner ? op : "key." + op, name, item: value.data, values };
}
const print = (obj: unknown) => console.error(JSON.stringify(obj, null, 2));
async function confirm(
  name: string,
  r: ReturnType<typeof review>,
  plaintext: boolean,
) {
  check(process.stdin.isTTY, "approval requires an interactive terminal");
  console.error(r.source + "\nSHA-256 " + r.digest);
  if (r.inject.length) {
    console.error(
      t(
        "This Python script can store or send these plaintext fields anywhere.",
      ),
      r.inject.join(", "),
    );
    check(
      plaintext,
      "review the script, then approve with --allow-plaintext to grant access",
    );
  }
  const code = r.type !== "http";
  const answer = await terminal(
    t(
      code
        ? "Type the exact action name to approve"
        : "Review destination and data. Approve? [Y/n]",
    ),
  );
  check(
    code ? answer === name : /^y?$/i.test(answer),
    "cancelled; no changes saved",
  );
  return {
    name,
    digest: r.digest,
    updated: r.updated,
    confirm: answer,
    allowPlaintext: plaintext,
  };
}
export async function reviewTickets(
  o: Options,
  call: (j: Job) => Promise<unknown>,
  v?: Vault,
  key?: Buffer,
) {
  const [, op, id] = o.words;
  const list = async () => (await call({ op: "approval.list" })) as Info[];
  async function reviewOne(ticket: string, reject = false) {
    const view = (await call({ op: "approval.show", ticket })) as ReturnType<
      typeof inspect
    >;
    if (reject)
      return call({ op: "approval.reject", ticket, updated: view.snapshot });
    check(
      !view.ownerInput,
      "Enter the credential in the local dashboard under Pending approvals.",
    );
    print(view);
    const j: Job = { op: "approval.approve", ticket, name: view.name };
    if (view.review)
      Object.assign(
        j,
        await confirm(view.name, view.review, !!o.flags["allow-plaintext"]),
      );
    else {
      if (view.op === "role.add")
        j.name = validName(
          (
            await terminal(t("New role name (inherits default permissions)"))
          ).trim(),
        );
      check(
        (
          await terminal(t("Approve this exact operation? [y/N]"))
        ).toLowerCase() === "y",
        "cancelled",
      );
    }
    return call({ ...j, updated: view.snapshot });
  }
  if (op === "list") return list();
  if (op === "show") return call({ op: "approval.show", ticket: id });
  if (op === "approve" || op === "reject")
    return reviewOne(id, op === "reject");
  check(op === "watch");
  if (o.flags.popup) {
    check(v && key && !o.tty, "delegated reviewers must use terminal review");
    const result: Fields = {};
    for (const i of await list())
      if (["key.use", "action.add"].includes(i.op)) {
        const d = await prompt(
          v,
          key,
          { op: "approval.prompt" },
          pendingStep(i),
          i.actor,
          undefined,
          true,
        );
        result[i.id] = d.status;
      }
    return result;
  }
  console.error(t("Watching approval requests. Ctrl+C stops the reviewer."));
  const seen = new Set<string>();
  async function visit() {
    for (const i of await list())
      if (!seen.has(i.id)) {
        seen.add(i.id);
        try {
          print(await reviewOne(i.id));
        } catch {
          console.error(t("cancelled"));
        }
      }
  }
  if (v) {
    const events = watch(v.dir);
    await visit();
    for await (const _ of events) await visit();
  } else {
    let rev = -1;
    for (;;) {
      const n = (await call({ op: "approval.revision" })) as number;
      if (n !== rev) {
        rev = n;
        await visit();
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
}
export async function owner(v: Vault, o: Options) {
  const {
    words: [op, verb, arg],
    args,
    flags,
    tty,
  } = o;
  // An OS keyring can open the managed compartment, but only an actual
  // desktop decision can skip reauthentication for this one HTTPS ticket.
  if (
    op === "approvals" &&
    verb === "approve" &&
    !tty &&
    /^[a-f0-9]{24}$/.test(arg) &&
    v.meta?.system
  ) {
    let managed: Buffer | undefined;
    try {
      managed = v.automatic();
    } catch {
      /* Fall back to private terminal review. */
    }
    if (managed)
      try {
        const info = transact(v, managed, (s) => {
          const i = s.tickets[arg]?.info;
          if (
            !s.access ||
            s.access.users?.[s.access.ids[self]]?.reviewer ||
            i?.status !== "pending" ||
            i.mode !== "ask_no_password" ||
            !["action.add", "key.use"].includes(i.op)
          )
            return;
          return i;
        });
        if (info) {
          const d = await prompt(
            v,
            managed,
            { op: "approval.prompt" },
            pendingStep(info),
            info.actor,
            undefined,
            true,
          );
          if (d.prompted)
            return transact(v, managed, (s) => s.tickets[arg].info);
        }
      } finally {
        managed.fill(0);
      }
  }
  const keys = v.keys(
      await secret("keyper " + op + " · " + t("Vault password"), tty),
    ),
    key = keys.subarray(0, 32);
  const auth = {
    owner: true,
    terminal: true,
    verified: true,
    browser: false,
    who: self,
  };
  function tx<T>(fn: (s: State) => T) {
    return transact(v, key, fn, true);
  }
  const call = async (j: Job) =>
    tx((s) => ownerAction(s, j, keys, auth, !!v.meta?.system));
  try {
    if (op === "approvals") return await reviewTickets(o, call, v, key);
    if (op === "audit") return tx((s) => s.audit);
    if (op === "access") {
      if (verb === "show") return tx((s) => ({ access: s.access }));
      check(
        verb === "reset" || (verb === "apply" && arg),
        "use access apply FILE.yaml, show or reset",
      );
      const c =
        verb === "apply"
          ? resolveAccess(
              yaml(
                file(arg),
                "invalid access YAML: specify default and optional roles",
              ),
            )
          : null;
      const previous = tx((s) => digest(s.access));
      print(c);
      console.error(
        t("This replaces access settings and cancels outstanding requests."),
      );
      check(
        (await terminal(t("Type %s to confirm", verb))) === verb,
        "cancelled",
      );
      return tx((s) => {
        check(digest(s.access) === previous, stale);
        replaceAccess(s, c);
        return ok;
      });
    }
    if (op === "policy") {
      if (verb === "list") return tx((s) => s.policies);
      const name = validName(arg);
      if (verb === "disable")
        return tx((s) => {
          disablePolicy(s, name);
          return ok;
        });
      check(verb === "add", "use policy add, list or disable");
      const p = {
        name,
        credential: args.credential,
        host: (args.host || "").toLowerCase(),
        method: (args.method || "").toUpperCase(),
        field: args.field || "token",
        header: (args.header || "authorization").toLowerCase(),
        path: args.path || "",
        disabled: false,
      };
      const revision = tx((s) => {
        checkPolicy(s, p);
        return s.items[p.credential].updated;
      });
      console.error(
        t(
          "Auto-approve matching HTTPS requests. An omitted path grants ALL paths.",
        ),
      );
      print(p);
      check(
        (await terminal(t("Type the rule name to enable"))) === name,
        "cancelled",
      );
      return tx((s) => {
        checkPolicy(s, p);
        check(s.items[p.credential].updated === revision, stale);
        s.policies[name] = p;
        record(s, "policy.add", name);
        return ok;
      });
    }
    if (op === "group")
      return await call({ op: "group", name: validName(arg) });
    if (op !== "action") {
      const name = validName(verb);
      check(["add", "update", "disable", "enable", "delete"].includes(op));
      if (op === "add" || op === "update") {
        const prev = tx((s) => s.items[name]);
        const job = await fill(op, name, prev, o, true);
        return tx((s) => {
          check(s.items[name]?.updated === prev?.updated, stale);
          return ownerAction(s, job, keys, auth, false);
        });
      }
      return await call({ op, name });
    }
    const plaintext = !!flags["allow-plaintext"];
    if (verb === "import") {
      const src = source(arg, args.script),
        a = parse(src);
      if (!flags.approve) return tx((s) => save(s, src));
      const { previous, r } = tx((s) => ({
        previous: s.actions[a.name],
        r: review(s, a.name, src),
      }));
      const ack = await confirm(a.name, r, plaintext);
      check(src === source(arg, args.script), stale);
      return tx((s) => {
        check(digest([s.actions[a.name]]) === digest([previous]), stale);
        save(s, src);
        return approve(s, { op: "action.approve", ...ack }, true);
      });
    }
    const name = validName(arg);
    if (verb === "disable" || verb === "delete")
      return await call({ op: "action." + verb, name });
    if (verb === "edit" || verb === "create") {
      const old = tx((s) => s.actions[name]),
        tpl = args.template || "github";
      check(!!old === (verb === "edit"), "check action name or use edit");
      const src =
        old?.source ??
        providers[validName(tpl)]
          ?.replace(tpl + ".example", name)
          .replace(
            "credential: " + tpl,
            "credential: " + validName(args.credential || tpl),
          );
      check(src, invalid);
      const dir = mkdtempSync(join(tmpdir(), "keyper-edit-")),
        path = join(dir, "action.yaml");
      try {
        writeFileSync(path, src, { mode: 0o600 });
        check(
          spawnSync(
            process.env.EDITOR || (win ? "notepad.exe" : "vi"),
            [path],
            { stdio: ["inherit", 2, 2] },
          ).status === 0,
          "cancelled",
        );
        const draft = source(path);
        check(parse(draft).name === name, invalid);
        return tx((s) => {
          check(digest([s.actions[name]]) === digest([old]), stale);
          return save(s, draft);
        });
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    check(["test", "approve", "enable"].includes(verb), invalid);
    const r = tx((s) => review(s, name));
    if (verb === "test")
      return {
        valid: true,
        digest: r.digest,
        inject: r.inject,
        approved: tx((s) => approved(s, name)),
      };
    const ack = await confirm(name, r, plaintext);
    return tx((s) =>
      approveByName(s, { op: "action.approve", ...ack }, key, auth),
    );
  } finally {
    keys.fill(0);
  }
}
