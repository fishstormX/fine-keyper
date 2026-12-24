import { test } from "node:test";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mkdtempSync, rmSync } from "node:fs";
import { Vault } from "../dist/vault.js";
import { transact, prompt } from "../dist/engine.js";
import { resolveAccess, self } from "../dist/access.js";
import { mutate, approved } from "../dist/catalog.js";
import { providers } from "../dist/action.js";
import { propose } from "../dist/tickets.js";
import { random } from "../dist/common.js";

test("the native prompt is exclusive, deferrable, and bound to the submitted snapshot", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "keyper-dialog-")),
    v = new Vault(dir),
    pw = random(),
    value = random();
  v.init(pw, true);
  const key = v.keys(pw).subarray(0, 32);
  t.after(() => {
    key.fill(0);
    v.db.close();
    rmSync(dir, { force: true, recursive: true });
  });
  const actor = { id: self, role: "agent" },
    g = { "action.add": "ask" };
  const tx = (fn) => transact(v, key, fn);
  const write = (op) =>
    tx((s) =>
      mutate(
        s,
        {
          op,
          item: { name: "github" },
          name: "github",
          values: { token: value },
        },
        key,
      ),
    );
  write("add");
  tx((s) => (s.access = resolveAccess({ default: g, roles: { agent: g } })));
  const submit = (name) =>
    tx((s) =>
      propose(s, actor, providers.github.replace("github.example", name)),
    );
  const d = submit("review-me");
  const run = (d, show, verify = async () => true) =>
    prompt(
      v,
      key,
      { op: "action.request" },
      structuredClone(d),
      actor,
      verify,
      false,
      show,
    );
  const status = (d) => tx((s) => s.tickets[d.ticket].info.status);
  await run(d, async (q) => {
    assert.ok(q.review.includes("review-me"));
    assert.ok(!JSON.stringify(q).includes(value));
    await run(d, () => assert.fail("duplicate popup"));
    return { choice: "later" };
  });
  assert.equal(status(d), "pending");
  const approve = async (q) =>
    q.review ? { choice: "approve" } : { choice: "input", values: [pw] };
  await assert.rejects(
    run(d, approve, async () => false),
    /changed/,
  );
  assert.equal(status(d), "pending");
  await run(d, async (q) =>
    q.review ? { choice: "approve" } : { choice: "cancel" },
  );
  assert.equal(status(d), "pending");
  assert.equal((await run(d, approve)).status, "approved");
  assert.ok(tx((s) => approved(s, d.name)));
  const rejected = submit("reject-me");
  await assert.rejects(
    run(rejected, async () => ({ choice: "reject" })),
    /rejected/,
  );
  assert.equal(status(rejected), "rejected");
  const stale = submit("stale");
  await assert.rejects(
    run(stale, async (q) => {
      if (q.review) write("update");
      return approve(q);
    }),
  );
  assert.ok(!tx((s) => approved(s, stale.name)));
});
