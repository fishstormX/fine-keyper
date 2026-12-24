import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { Vault } from "../dist/vault.js";
import { resolveAccess, self, rights } from "../dist/access.js";
import { client, ownerAction, transact } from "../dist/engine.js";
import { asset, random, win } from "../dist/common.js";
import { rpc, listen } from "../dist/transport.js";
import { execute } from "../dist/runner.js";
import {
  parse,
  providers,
  compose,
  split,
  validate,
  python,
} from "../dist/action.js";
import { mutate, review, matches } from "../dist/catalog.js";
import { decide, inspect } from "../dist/tickets.js";
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "keyper-"));
  const v = new Vault(dir),
    pw = random();
  v.init(pw, true);
  const key = v.keys(pw).subarray(0, 32);
  t.after(() => {
    v.db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, v, key };
}
test("IPC binds the actual operating system identity, refuses invalid service proofs and checks source", async (t) => {
  const dir = mkdtempSync(join(win ? tmpdir() : "/tmp", "keyper-"));
  const socket = win ? "test-" + random(8) : join(dir, "peer.sock");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ep = { token: random() };
  const fn = async (job, id, verify, local) => ({
    id,
    local,
    verified: await verify(),
  });
  for (const peer of [undefined, socket]) {
    const close = await listen(fn, ep, peer);
    try {
      const result = await rpc(
        peer || ep,
        { op: "ready", id: "99999" },
        async () => true,
      );
      assert.deepEqual(result, { id: self, local: !peer, verified: true });
      if (!peer)
        await assert.rejects(rpc({ ...ep, token: random() }, { op: "ready" }));
    } finally {
      close();
    }
  }
});
test("locked submissions are encrypted and only become unapproved drafts", (t) => {
  const { v, key, dir } = fixture(t);
  const source = providers.github.replace(
    "github.example",
    "draft." + random(8),
  );
  v.enqueue(source);
  assert.ok(!readFileSync(join(dir, "keyper-v2.db")).includes(source));
  const drafts = transact(v, key, (s) => s.actions);
  assert.deepEqual(Object.values(drafts), [{ source }]);
  assert.equal(v.db.prepare("select count(*) n from inbox").get().n, 0);
});
test("role bounds, permission checks and credential mutation approval", async (t) => {
  const { v, key } = fixture(t);
  const role = "codex",
    value = random(),
    grants = {
      "key.add": "ask",
      "role.add": "ask",
      "key.use": "ask_no_password",
    };
  v.change(
    key,
    (s) =>
      (s.access = resolveAccess({ default: grants, roles: { codex: grants } })),
  );
  const job = {
    op: "key.add",
    name: "github",
    role,
    item: { name: "github" },
    values: { token: value },
  };
  const d = await client(v, key, job);
  assert.equal(d.status, "pending");
  const view = v.change(key, (s) => inspect(s, d.ticket));
  assert.ok(!JSON.stringify(view).includes(value));
  const j = {
    op: "approval.approve",
    ticket: d.ticket,
    updated: view.snapshot,
    role,
  };
  await assert.rejects(client(v, key, { ...j, owner: true, verified: true }));
  await assert.rejects(client(v, key, { op: "get", name: "github", role }));
  await assert.rejects(
    client(v, key, { op: "approval.status", ticket: d.ticket }),
  );
  const auth = { owner: true, verified: true, who: self, browser: true };
  for (const a of [
    { ...auth, verified: false },
    { ...auth, owner: false },
  ])
    assert.throws(() => v.change(key, (s) => decide(s, j, key, a)));
  v.change(key, (s) => decide(s, j, key, auth));
  const catalog = await client(v, key, { op: "list", role });
  assert.equal(catalog.credentials.length, 1);
  assert.ok(!JSON.stringify(catalog).includes(value));
  assert.equal(catalog.audit, undefined);
  await assert.rejects(
    client(v, key, { op: "key.delete", role, name: "github" }),
  );
  await assert.rejects(
    client(v, key, { op: "role.request", role, name: "supplied" }),
  );
  assert.throws(() => resolveAccess({ default: { "role.add": "allow" } }));
  const c = resolveAccess({
    users: {
      self: {
        permissions: { "key.use": "ask" },
        roles: ["robot"],
        require_role: true,
      },
    },
    roles: { robot: { "key.use": "allow" } },
  });
  assert.throws(() => rights(c, { id: self }));
  assert.equal(
    rights(c, { id: self, role: "robot" }).permissions["key.use"],
    "ask",
  );
});
test("code approval stays terminal-only, tied to the reviewed credential and code", (t) => {
  const { v, key } = fixture(t);
  const name = "python.example";
  v.change(key, (s) => {
    mutate(
      s,
      {
        op: "add",
        item: { name: "python" },
        name: "python",
        values: { token: random() },
      },
      key,
    );
    s.actions[name] = { source: providers.python };
    const auth = {
      owner: true,
      verified: true,
      browser: true,
      who: self,
      terminal: false,
    };
    if (python()) {
      const r = review(s, name);
      const j = { name, op: "action.approve", confirm: name, ...r };
      assert.throws(() => ownerAction(s, j, key, auth, false));
      mutate(
        s,
        {
          op: "update",
          item: { name: "python" },
          name: "python",
          values: { token: random() },
        },
        key,
      );
      assert.throws(() =>
        ownerAction(s, j, key, { ...auth, terminal: true }, false),
      );
    }
  });
});
test("policies require the exact transport and credential placement", () => {
  const a = parse(providers.github);
  const rule = {
    name: "rule",
    method: "GET",
    host: "api.github.com",
    path: "/user",
    credential: "github",
    header: "authorization",
    field: "token",
  };
  assert.ok(matches(rule, a));
  for (const change of [
    { method: "POST" },
    { type: "command" },
    { type: "python" },
    { url: "https://api.github.com/other" },
    { url: "https://api.github.com.example.invalid/user" },
    { json: { nested: ["{{secret.token}}"] } },
    { headers: { ...a.headers, "X-Public": "irrelevant" } },
  ])
    assert.ok(!matches(rule, { ...a, ...change }));
});
test("CLI never accepts piped passwords and installs only unmodified skills", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "keyper-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (argv, lang = "en") =>
    spawnSync(
      process.execPath,
      [resolve("dist/cli.js"), "--json", "--terminal", ...argv],
      {
        input: random() + "\n",
        encoding: "utf8",
        env: {
          ...process.env,
          KEYPER_HOME: join(dir, "vault"),
          HOME: dir,
          USERPROFILE: dir,
          KEYPER_LANG: lang,
        },
      },
    );
  const result = run(["init", "--manual"]);
  assert.notEqual(result.status, 0);
  assert.match(JSON.parse(result.stderr).error, /interactive terminal/);
  assert.equal(JSON.parse(run(["doctor"]).stdout).initialized, false);
  assert.notEqual(run(["init", "--prompt"]).status, 0);
  for (const lang of ["en", "fr", "zh", "es", "ko", "ja"]) {
    const x = run(["list"], lang);
    assert.equal(x.status, 1);
    assert.ok(
      x.stderr.includes(
        lang === "en"
          ? "run keyper init first"
          : JSON.parse(asset("i18n/" + lang + ".json"))[
              "run keyper init first"
            ],
      ),
    );
  }
  const manage = (op) => run(["skill", op, "--agent", "codex"]);
  assert.equal(JSON.parse(manage("install").stdout).codex, "installed");
  assert.equal(JSON.parse(manage("uninstall").stdout).codex, "absent");
  assert.equal(manage("install").status, 0);
  const path = join(dir, ".agents/skills/fine-keyper/SKILL.md");
  writeFileSync(path, "local changes");
  assert.notEqual(manage("uninstall").status, 0);
  assert.equal(readFileSync(path, "utf8"), "local changes");
});
test("command fields go to stdin, never argv or inherited environment", async () => {
  const token = random();
  const data = { token };
  const a = {
    type: "command",
    program: process.execPath,
    stdin: "{{secret.token}}",
    args: [
      "-e",
      'const v=require("fs").readFileSync(0,"utf8");console.log(v.length,Boolean(process.env.HOME),process.argv.includes(v))',
    ],
    env: {},
  };
  assert.equal(
    (await execute(a, data, {})).trim(),
    token.length + " false false",
  );
  await assert.rejects(
    execute(
      { ...a, args: ["-e", "process.stdin.pipe(process.stdout)"] },
      data,
      {},
    ),
    /withheld/,
  );
  await assert.rejects(execute(a, data, { arg: "x" }));
});
test("all bundled Python examples compose, split and validate without contacting providers", async () => {
  for (const n of [
    "chat",
    "github-repos",
    "gitlab-review",
    "signed-event",
    "trusted-sign",
  ]) {
    const base = "examples/python/" + n;
    const src = compose(asset(base + ".yaml"), asset(base + ".py"));
    assert.equal(split(src).source, asset(base + ".yaml"));
    const a = parse(src);
    validate(a, ["key", "token"]);
    if (n === "trusted-sign" && python()) {
      const x = await execute(a, { key: random() }, { build: "7" });
      assert.equal(x.build, "7");
      assert.match(x.signature, /^[0-9a-f]{64}$/);
    }
  }
});
