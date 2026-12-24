import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import {
  providers,
  parse,
  render,
  guard,
  compose,
  python,
  validate,
} from "../dist/action.js";
import { execute } from "../dist/runner.js";
import { Vault } from "../dist/vault.js";
import {
  mutate,
  approved,
  disablePolicy,
  review,
  fields,
} from "../dist/catalog.js";
import { resolveAccess, self } from "../dist/access.js";
import { propose, queue, decide, consume, expire } from "../dist/tickets.js";
import { random } from "../dist/common.js";

test("templates, path injection, typed inputs, signatures and reflection guard", () => {
  for (const src of Object.values(providers)) parse(src);
  for (const end of ["\n", "\r\n"])
    assert.equal(
      parse(
        [
          "name: old",
          "type: http",
          "credential: github",
          "url: https://example.invalid",
        ].join(end),
      ).description,
      "",
    );
  const token = random(),
    data = { token };
  const a = parse(providers.gitlab);
  assert.match(
    render(a, data, { project: "hello world" }).url.pathname,
    /hello%20world/,
  );
  for (const project of ["..", "a/b", "%2f"])
    assert.throws(() => render(a, data, { project }));
  const h = render(parse(providers.hmac), data, { message: "example" });
  assert.equal(
    h.headers["x-signature"],
    createHmac("sha256", token).update("example").digest("hex"),
  );
  const chat = parse(
    providers.openai + '\nmethod: POST\njson: {messages: "{{input.messages}}"}',
  );
  const messages = [{ role: "user", content: "{{secret.token}}" }];
  assert.deepEqual(JSON.parse(render(chat, data, { messages }).body), {
    messages,
  });
  for (const v of [
    token,
    Buffer.from(token).toString("hex"),
    Buffer.from(token).toString("base64"),
  ])
    assert.throws(() => guard(v, data));
  assert.throws(() => parse(providers.github + "\nheaders: {}"));
  assert.throws(() =>
    parse(providers.github.replace("api.github.com", "{{input.host}}")),
  );
  assert.throws(() => validate(a, []));
});
test(
  "injected Python receives only selected stdin fields and cannot return plaintext",
  { skip: !python() },
  async () => {
    const src = "name: code\ntype: python\ncredential: github\ninject: [token]";
    const data = { token: random(), other: random() };
    const action = (body) =>
      parse(compose(src, "def main(secrets):\n    return " + body));
    assert.deepEqual(await execute(action("list(secrets.keys())"), data, {}), [
      "token",
    ]);
    await assert.rejects(
      execute(action('secrets["token"]'), data, {}),
      /withheld/,
    );
  },
);
test("encrypted vault, rollback, roles, policy revocation and single-use tickets", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "keyper-test-")),
    v = new Vault(dir),
    pw = random(),
    token = random();
  t.after(() => {
    v.db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  v.init(pw, true);
  assert.throws(() => v.keys(random()));
  const key = v.keys(pw).subarray(0, 32),
    actor = { id: self };
  const write = (s, op) =>
    mutate(
      s,
      { op, name: "github", item: { name: "github" }, values: { token } },
      key,
    );
  const src = providers.github,
    n = "github.example";
  v.change(key, (s) => {
    write(s, "add");
    assert.throws(() => fields(s, "github", "manual", key));
    s.policies.gh = {
      name: "gh",
      credential: "github",
      host: "api.github.com",
      field: "token",
      header: "authorization",
      method: "GET",
      path: "/user",
      disabled: false,
    };
    assert.equal(propose(s, actor, src).status, "approved");
    assert.ok(approved(s, n));
    s.actions[n].source += "\n";
    assert.ok(!approved(s, n));
    s.actions[n].source = src;
    disablePolicy(s, "gh");
    assert.ok(!approved(s, n));
    delete s.actions[n];
    assert.throws(() =>
      resolveAccess({
        default: { "key.use": "ask" },
        roles: { bot: { "key.use": "allow" } },
      }),
    );
    s.access = resolveAccess({
      default: { "action.add": "ask", "key.use": "ask_no_password" },
    });
    const d = propose(s, actor, src);
    const auth = {
      owner: true,
      verified: false,
      browser: true,
      terminal: false,
      who: self,
    };
    const grant = (d) =>
      decide(
        s,
        {
          op: "approval.approve",
          ticket: d.ticket,
          updated: d.digest,
          digest: review(s, n).digest,
        },
        key,
        auth,
      );
    assert.throws(() => grant(d));
    auth.verified = true;
    grant(d);
    const run = { op: "run", name: n, values: { x: "1" } };
    const use = queue(s, actor, "key.use", run, "ask_no_password");
    grant(use);
    run.ticket = use.ticket;
    assert.throws(() => consume(s, actor, { ...run, values: { x: "2" } }));
    consume(s, actor, run);
    assert.throws(() => consume(s, actor, run));
    const pending = queue(s, actor, "key.use", run, "ask");
    write(s, "update");
    assert.ok(!approved(s, n));
    assert.throws(() => grant(pending));
    s.tickets[pending.ticket].info.expires = 0;
    expire(s);
    assert.equal(s.tickets[pending.ticket].info.status, "expired");
  });
  assert.throws(() =>
    v.change(key, (s) => {
      delete s.items.github;
      throw Error();
    }),
  );
  assert.equal(
    v.change(key, (s) => fields(s, "github", "managed", key)).token,
    token,
  );
  assert.ok(!readFileSync(join(dir, "keyper-v2.db")).includes(token));
});
