import type { DatabaseSync } from "node:sqlite";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { hashRawSync } from "@node-rs/argon2";
import nacl from "tweetnacl";
import { join } from "node:path";
import { existsSync, lstatSync, mkdirSync } from "node:fs";
import {
  badPassword,
  check,
  fail,
  home,
  locked,
  random,
  win,
} from "./common.js";
import type { State } from "./model.js";
export function seal(key: Buffer, value: unknown, context: string) {
  const nonce = randomBytes(12),
    cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(context));
  return Buffer.concat([
    nonce,
    cipher.update(JSON.stringify(value)),
    cipher.final(),
    cipher.getAuthTag(),
  ]).toString("base64");
}
export function open<T>(key: Buffer, data: string, context: string): T {
  try {
    const bytes = Buffer.from(data, "base64"),
      cipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
    cipher.setAAD(Buffer.from(context));
    cipher.setAuthTag(bytes.subarray(-16));
    const clear = Buffer.concat([
      cipher.update(bytes.subarray(12, -16)),
      cipher.final(),
    ]);
    try {
      return JSON.parse(clear.toString());
    } finally {
      clear.fill(0);
    }
  } catch {
    fail(badPassword);
  }
}
function derive(p: string, salt: string) {
  return hashRawSync(p, {
    salt: Buffer.from(salt, "hex"),
    algorithm: 2,
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 2,
    outputLen: 32,
  });
}
function keyring(id: string) {
  const { Entry } = createRequire(import.meta.url)(
    "@napi-rs/keyring",
  ) as typeof import("@napi-rs/keyring");
  return new Entry("fine-keyper", id, { linux: { store: "secret-service" } });
}
type Meta = {
  id: string;
  salt: string;
  wrapped: string;
  pub: Uint8Array;
  system: number;
  locked: number;
  configured: number;
  rev: number;
};
// Load SQLite only when opening a vault. Node 22 and early Node 24 emit a
// synchronous experimental notice on first load that would corrupt JSON errors.
// Keep every other warning and restore the handler before opening any files.
function sqlite() {
  const emit = process.emitWarning;
  try {
    process.emitWarning = function (...args: unknown[]) {
      if (
        args[1] === "ExperimentalWarning" &&
        String(args[0]).startsWith("SQLite is an experimental feature")
      )
        return;
      Reflect.apply(emit, process, args);
    };
    return createRequire(import.meta.url)(
      "node:sqlite",
    ) as typeof import("node:sqlite");
  } finally {
    process.emitWarning = emit;
  }
}
export class Vault {
  readonly db: DatabaseSync;
  readonly dir: string;
  constructor(dir = home) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = lstatSync(dir);
    check(
      st.isDirectory() &&
        (win || (st.uid === process.getuid!() && (st.mode & 0o077) === 0)),
      "vault directory must be private",
    );
    const path = join(dir, "keyper-v2.db");
    if (existsSync(path)) check(lstatSync(path).isFile());
    const { DatabaseSync } = sqlite();
    this.db = new DatabaseSync(path);
    this.db.exec(
      "PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS vault(slot INTEGER PRIMARY KEY CHECK(slot=1),id TEXT,salt TEXT,wrapped TEXT,pub BLOB,system INTEGER,locked INTEGER,configured INTEGER,rev INTEGER,data TEXT); CREATE TABLE IF NOT EXISTS inbox(seq INTEGER PRIMARY KEY AUTOINCREMENT,box BLOB);CREATE TABLE IF NOT EXISTS prompts(id TEXT PRIMARY KEY,until INTEGER)",
    );
  }
  get meta() {
    return this.db
      .prepare(
        "SELECT id,salt,wrapped,pub,system,locked,configured,rev FROM vault",
      )
      .get() as Meta | undefined;
  }
  init(password: string, manual: boolean) {
    check(!this.meta, "vault already exists");
    check(password.length >= 12, "use at least 12 characters");
    const id = random(16),
      salt = random(16),
      keys = randomBytes(64),
      managed = keys.subarray(0, 32),
      pair = nacl.box.keyPair();
    const state: State = {
      items: {},
      actions: {},
      groups: ["default"],
      templates: {},
      policies: {},
      access: null,
      tickets: {},
      audit: [],
      uiVerify: false,
      inboxKey: Buffer.from(pair.secretKey).toString("base64"),
    };
    const wrapping = derive(password, salt);
    try {
      const wrapped = seal(wrapping, keys.toString("base64"), "keys:" + id);
      this.db
        .prepare("INSERT INTO vault VALUES(1,?,?,?,?,0,0,0,0,?)")
        .run(
          id,
          salt,
          wrapped,
          pair.publicKey,
          seal(managed, state, "state:" + id),
        );
      if (!manual)
        try {
          const store = keyring(id);
          store.setPassword(managed.toString("base64"));
          if (store.getPassword() === managed.toString("base64"))
            this.db.exec("UPDATE vault SET system=1");
        } catch {
          /* Manual unlock remains available. */
        }
      return {
        system_keyring: !!(this.meta as Meta | undefined)?.system,
        next: "keyper ui",
      };
    } finally {
      keys.fill(0);
      wrapping.fill(0);
      pair.secretKey.fill(0);
    }
  }
  keys(password: string) {
    const m = this.meta;
    check(m, "run keyper init first");
    const wrapping = derive(password, m.salt);
    try {
      const keys = Buffer.from(
        open<string>(wrapping, m.wrapped, "keys:" + m.id),
        "base64",
      );
      check(keys.length === 64, badPassword);
      return keys;
    } finally {
      wrapping.fill(0);
    }
  }
  automatic() {
    const m = this.meta;
    check(m?.system && !m.locked, locked);
    try {
      const key = Buffer.from(keyring(m.id).getPassword() || "", "base64");
      check(key.length === 32);
      return key;
    } catch {
      fail(locked);
    }
  }
  setLocked(value: boolean) {
    this.db.prepare("UPDATE vault SET locked=?").run(Number(value));
  }
  // Never keep an SQLite transaction open across I/O, UI prompts or child execution.
  change<T>(key: Buffer, fn: (s: State) => T, owner = false): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const m = this.meta;
      check(m, "run keyper init first");
      check(owner || !m.locked, locked);
      const previous = this.db.prepare("SELECT data FROM vault").get()!
        .data as string;
      const ctx = "state:" + m.id;
      const state = open<State>(key, previous, ctx);
      const before = JSON.stringify(state),
        result = fn(state);
      check(!(result instanceof Promise));
      if (JSON.stringify(state) !== before)
        this.db
          .prepare("UPDATE vault SET data=?,configured=?,rev=rev+1")
          .run(seal(key, state, ctx), Number(!!state.access));
      this.db.exec("COMMIT");
      return result;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  enqueue(source: string) {
    const m = this.meta;
    check(m && !m.configured);
    const pair = nacl.box.keyPair(),
      nonce = randomBytes(24);
    const box = nacl.box(Buffer.from(source), nonce, m.pub, pair.secretKey);
    pair.secretKey.fill(0);
    const r = this.db
      .prepare(
        "INSERT INTO inbox(box) SELECT ? WHERE (SELECT count(*) FROM inbox)<32 AND (SELECT configured FROM vault)=0",
      )
      .run(Buffer.concat([pair.publicKey, nonce, box]));
    check(r.changes, "locked inbox full; owner must unlock");
  }
  drain(s: State, receive: (source: string) => void) {
    // Removing ciphertext and accepting a proposal happen in one transaction.
    for (const row of this.db
      .prepare("SELECT seq,box FROM inbox ORDER BY seq")
      .all()) {
      this.db.prepare("DELETE FROM inbox WHERE seq=?").run(row.seq);
      if (s.access) continue;
      try {
        const b = Buffer.from(row.box as Uint8Array),
          msg = nacl.box.open(
            b.subarray(56),
            b.subarray(32, 56),
            b.subarray(0, 32),
            Buffer.from(s.inboxKey, "base64"),
          );
        if (msg) receive(Buffer.from(msg).toString());
      } catch {
        /* Ignore malformed or duplicate untrusted submissions. */
      }
    }
  }
  claim(id: string) {
    this.db.prepare("DELETE FROM prompts WHERE until<?").run(Date.now());
    return !!this.db
      .prepare("INSERT OR IGNORE INTO prompts VALUES(?,?)")
      .run(id, Date.now() + 245000).changes;
  }
  release(id: string) {
    this.db.prepare("DELETE FROM prompts WHERE id=?").run(id);
  }
}
