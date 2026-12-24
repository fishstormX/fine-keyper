#!/usr/bin/env node
import { parseArgs } from "node:util";
import {
  check,
  errorText,
  fail,
  invalid,
  locked,
  ok,
  sha,
  sleep,
  stale,
  t,
  validName,
  version,
  type Fields,
} from "./common.js";
import { remote, openPage, secret, windowsDialogStatus } from "./desktop.js";
import { help } from "./help.js";
import { skills } from "./skills.js";
import { Vault } from "./vault.js";
import { owner, source, fill, reviewTickets, type Options } from "./owner.js";
import { parse, providers, python, describe } from "./action.js";
import { client, type Verify } from "./engine.js";
import { dashboard, endpoint, serve } from "./service.js";
import { rpc } from "./transport.js";
import type { Decision, Job, Info } from "./model.js";
import type { catalog } from "./catalog.js";
import type { rights } from "./access.js";
process.umask(0o077);
const argv = process.argv.slice(2),
  json = argv.includes("--json");
function options(): Options {
  const bool =
    "json terminal owner wait reviewer no-open prompt manual approve allow-plaintext popup all".split(
      " ",
    );
  const str =
    "role socket ticket timeout port mode fields group tags description script agent credential template host path header field method".split(
      " ",
    );
  const opts: Record<
    string,
    { type: "boolean" | "string"; multiple?: boolean }
  > = { input: { type: "string", multiple: true } };
  for (const key of bool) opts[key] = { type: "boolean" };
  for (const key of str) opts[key] = { type: "string" };
  try {
    const {
      values,
      positionals: words,
      tokens,
    } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: opts,
      tokens: true,
    });
    const flags: Record<string, boolean> = {},
      args: Fields = {};
    for (const token of tokens)
      if (token.kind === "option" && token.name !== "input") {
        check(
          !Object.hasOwn(args, token.name) && !Object.hasOwn(flags, token.name),
        );
        if (typeof token.value === "string") {
          check(token.value && !token.value.startsWith("--"));
          args[token.name] = token.value;
        } else flags[token.name] = true;
      }
    if (values.input) {
      check(words[0] === "run");
      args.input = JSON.stringify(values.input);
    }
    if (args.role) validName(args.role);
    if (args.ticket)
      check(words[0] === "run" && /^[a-f0-9]{24}$/.test(args.ticket));
    const wait = args.timeout ? Number(args.timeout) : flags.wait ? 300 : 0;
    check(
      Number.isInteger(wait) && wait >= (args.timeout ? 1 : 0) && wait <= 900,
    );
    check(
      !flags.owner ||
        (!args.role &&
          !args.socket &&
          !wait &&
          (["add", "update", "delete", "enable", "disable", "audit"].includes(
            words[0],
          ) ||
            (words[0] === "action" &&
              ["delete", "disable"].includes(words[1])))),
    );
    return {
      flags,
      args,
      words,
      wait,
      tty: !!(flags.terminal || flags.reviewer || remote),
    };
  } catch {
    fail("unknown command; see keyper --help");
  }
}
async function main() {
  if (
    !argv.length ||
    argv.some((a) => ["-h", "--help"].includes(a)) ||
    argv[0] === "help"
  )
    return help();
  if (["version", "--version"].includes(argv[0])) return version;
  const o = options(),
    {
      args: a,
      flags: f,
      words: [op, name = "", arg = ""],
      tty,
      wait,
    } = o;
  if (op === "skill") return skills(name, a.agent, f.all);
  if (op === "provider") {
    if (name === "list") return Object.keys(providers).sort();
    check(name === "show" && providers[validName(arg)], invalid);
    return providers[arg];
  }
  const socket = ["ui", "unlock"].includes(op) ? undefined : a.socket,
    scoped = !!(socket || a.role);
  if (scoped)
    check(
      [
        "doctor",
        "list",
        "role",
        "roles",
        "credential",
        "permissions",
        "approve",
        "approvals",
        "run",
        "action",
        "add",
        "update",
        "delete",
        "enable",
        "disable",
      ].includes(op),
    );
  const v = socket ? undefined : new Vault();
  async function call(j: Job, verify?: Verify): Promise<unknown> {
    j = { ...j, role: a.role, noPopup: tty, promptSeconds: wait || undefined };
    if (socket) return rpc(socket, j, verify);
    const ep = endpoint(v!);
    try {
      if (ep) return await rpc(ep, j, verify);
      if (j.op === "lock") {
        v!.setLocked(true);
        return ok;
      }
      const key = v!.automatic();
      try {
        return await client(v!, key, j, undefined, verify);
      } finally {
        key.fill(0);
      }
    } catch (e) {
      if (
        j.op === "action.request" &&
        !a.role &&
        errorText(e) === locked &&
        !v!.meta?.configured
      ) {
        const src = j.source!,
          x = parse(src);
        v!.enqueue(src);
        return { status: "pending", name: x.name, digest: sha(src) };
      }
      throw e;
    }
  }
  const list = async () =>
    (await call({ op: "list" })) as ReturnType<typeof catalog>;
  const permissions = async () =>
    (await call({ op: "permissions" })) as ReturnType<typeof rights>;
  async function status(ticket: string, end: number) {
    check(/^[a-f0-9]{24}$/.test(ticket), stale);
    for (;;) {
      const i = (await call({ op: "approval.status", ticket })) as Info;
      if (i.status !== "pending" || Date.now() >= end) return i;
      await sleep(Math.min(850, end - Date.now()));
    }
  }
  async function dispatch(j: Job, verify?: Verify) {
    const end = Date.now() + wait * 1000;
    const d = (await call(j, verify)) as Decision;
    if (j.ticket || !d || d.status !== "pending" || !d.ticket) return d;
    const id = d.ticket;
    check(/^[a-f0-9]{24}$/.test(id), stale);
    const page = (
      {
        "role.setup": "new-role",
        "role.request": "role-request",
        "credential.setup": "new-credential",
      } as Fields
    )[j.op];
    if (page) {
      d.next =
        page === "new-role"
          ? "owner_role_setup"
          : page === "role-request"
            ? "owner_role_review"
            : "owner_credential_input";
      if (page !== "new-role")
        d.message = t(
          page === "role-request"
            ? "Start keyper ui and open Pending approvals to review this role request."
            : "Enter the credential in the local dashboard under Pending approvals.",
        );
    }
    if (page && v) {
      if (!endpoint(v))
        try {
          await dashboard(v, "start", 17861, undefined, tty, false);
        } catch {}
      const ep = endpoint(v);
      if (ep) {
        d.reviewUrl = "http://127.0.0.1:" + ep.port + "/#" + page + "=" + id;
        delete d.message;
        d.opened = !tty && !f["no-open"] && openPage(d.reviewUrl);
      }
    }
    if (!wait || d.prompted) return d;
    const i = await status(id, end);
    if (i.status === "approved" && j.op === "run")
      return call({ ...j, ticket: id });
    if (i.status !== "pending") {
      d.status = i.status;
      Object.assign(d, { createdRole: i.createdRole });
    }
    return d;
  }
  if (op === "doctor") {
    const ready =
      v && !v.meta ? false : await call({ op: "ready" }).catch(() => false);
    return {
      product: "fine-keyper",
      version,
      platform: process.platform,
      windows_dialog: windowsDialogStatus(tty),
      initialized: v ? !!v.meta : undefined,
      keyring_configured: v ? !!v.meta?.system : undefined,
      locked: !ready,
      service: v ? !!endpoint(v) : true,
      python: python(),
      skills: skills(),
    };
  }
  if (op === "init") {
    check(!v!.meta, "vault already exists");
    check(
      !name &&
        Object.keys(a).length === 0 &&
        Object.keys(f).every((k) =>
          ["manual", "json", "terminal", "prompt"].includes(k),
        ),
    );
    return v!.init(
      await secret(
        "keyper init · " + t("New vault password (12+ characters)"),
        tty,
        true,
        f.prompt,
      ),
      !!f.manual,
    );
  }
  check(socket || v?.meta, "run keyper init first");
  switch (op) {
    case "ui":
      check(
        !arg &&
          !wait &&
          (!["status", "stop"].includes(name) ||
            (!a.port && !a.socket && !f["no-open"])),
      );
      return dashboard(
        v!,
        name,
        a.port ? Number(a.port) : 17861,
        a.socket,
        tty,
        !tty && !f["no-open"],
      );
    case "unlock":
      return serve(
        v!,
        0,
        a.socket,
        tty,
        false,
        await secret(t("Vault password"), tty),
      );
    case "lock":
      return call({ op });
    case "get":
      return fail("Manual credentials can only be revealed in the dashboard.");
    case "roles":
      return call({ op });
    case "role":
      check(!arg && ["request", "setup"].includes(name));
      if (name === "setup") {
        check(!scoped && !wait);
        if (!endpoint(v!))
          await dashboard(v!, "start", 17861, undefined, tty, false);
      }
      return dispatch({ op: "role." + name });
    case "credential":
      check(name === "setup");
      return dispatch({
        op: "credential.setup",
        name: validName(arg),
        item: { name: arg, fields: (a.fields || "token").split(",") },
      });
    case "permissions": {
      const r = await permissions();
      if (name) {
        check(Object.hasOwn(r.permissions, name), "unknown operation");
        r.permissions = { [name]: r.permissions[name] };
      }
      return r;
    }
    case "approve": {
      check(/^[0-9a-f]{24}$/.test(name) && !wait && !arg, stale);
      const d = (await call({
        op: "approval.prompt",
        ticket: name,
      })) as Decision;
      check(d.ticket === name, stale);
      if (
        d.status === "pending" &&
        !d.prompted &&
        d.next?.endsWith("confirmation")
      ) {
        const plain = d.next === "owner_plaintext_confirmation";
        d.ownerCommand =
          "keyper approvals approve " +
          name +
          " --terminal" +
          (plain ? " --allow-plaintext" : "");
        d.message =
          t(
            "The machine owner must run the following command in a private terminal to review and confirm this request. The agent must not run it.",
          ) +
          (plain
            ? " " +
              t(
                "This grants the Python script access to plaintext. Review the script first.",
              )
            : "");
      }
      return d;
    }
    case "approvals":
      check(
        ["status", "approve", "show", "list", "watch", "reject"].includes(name),
      );
      if (["approve", "show", "reject"].includes(name))
        check(/^[a-f0-9]{24}$/.test(arg), stale);
      if (name === "status") return status(arg, Date.now() + wait * 1000);
      check(!a.role);
      if (f.reviewer || socket) return reviewTickets(o, call);
      return owner(v!, o);
    case "run": {
      validName(name);
      const values: Fields = Object.create(null);
      for (const pair of JSON.parse(a.input || "[]")) {
        const ix = pair.indexOf("=");
        check(ix > 0, "use --input name=value");
        values[pair.slice(0, ix)] = pair.slice(ix + 1);
      }
      check(!arg, "use --input name=value");
      return dispatch({ op, name, values, ticket: a.ticket });
    }
    case "list":
      return (await list()).credentials;
    case "audit":
      return f.owner ? owner(v!, o) : (await list()).audit;
    case "policy":
      if (name === "list" && !v!.meta?.configured)
        return (await list()).policies;
      return owner(v!, o);
    case "group":
      if (name === "create") return owner(v!, o);
      return (await list()).groups;
    case "access":
      return owner(v!, o);
    case "action":
      if (name === "request") {
        check(
          !f.approve && !f["allow-plaintext"] && o.words.length === 3,
          invalid,
        );
        const src = source(arg, a.script);
        return dispatch({ op: "action.request", source: src }, async () => {
          try {
            return source(arg, a.script) === src;
          } catch {
            return false;
          }
        });
      }
      if (["list", "show", "export"].includes(name)) {
        const { actions } = await list();
        if (name === "list")
          return Object.fromEntries(
            Object.entries(actions).map(([k, b]) => [
              k,
              {
                ...describe(b.source),
                approved: !!b.approved,
                requested: !!b.requested,
                rule: b.rule || "",
              },
            ]),
          );
        check(actions[validName(arg)], invalid);
        return actions[arg].source;
      }
      if (!["delete", "disable"].includes(name)) {
        check(!scoped);
        return owner(v!, o);
      }
    // Action mutations share the same owner/role routing as credential changes.
    case "delete":
    case "enable":
    case "disable":
    case "add":
    case "update": {
      const key = validName(op === "action" ? arg : name);
      if (f.owner || (!scoped && !v!.meta?.configured)) return owner(v!, o);
      const operation = op === "action" ? "action." + name : "key." + op;
      if (["add", "update"].includes(op)) {
        check((await permissions()).permissions[operation] !== "deny");
        const prev =
          op === "update"
            ? (await list()).credentials.find((c) => c.name === key)
            : undefined;
        return dispatch(await fill(op, key, prev, o, false));
      }
      return dispatch({ op: operation, name: key });
    }
    default:
      fail("unknown command; see keyper --help");
  }
}
function localizedError(message: string) {
  for (const template of [
    "approval rejected (ticket %s)",
    "source file changed during review; ticket %s remains pending",
    "upstream HTTP %s",
    "permission denied: %s",
  ]) {
    const [prefix, suffix] = template.split("%s");
    if (message.startsWith(prefix) && message.endsWith(suffix))
      return t(
        template,
        message.slice(prefix.length, message.length - suffix.length),
      );
  }
  return t(message);
}
try {
  const data = (await main()) as Record<string, unknown> | string | undefined;
  if (!json && typeof data === "string") console.log(data);
  else if (
    !json &&
    typeof data === "object" &&
    argv.includes("approve") &&
    data?.ownerCommand
  )
    console.log(data.message + "\n" + data.ownerCommand);
  else if (!json && argv[0] === "ui" && typeof data === "object" && data)
    console.log(
      data.running
        ? t("Dashboard running") + " · " + data.url + " · PID " + data.pid
        : t("Dashboard stopped"),
    );
  else if (data !== undefined)
    console.log(JSON.stringify(data ?? null, null, json ? undefined : 2));
} catch (e) {
  const error = localizedError(errorText(e));
  console.error(json ? JSON.stringify({ error }) : error);
  process.exitCode = 1;
}
