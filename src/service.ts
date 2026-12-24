import { createServer, type ServerResponse } from "node:http";
import { join } from "node:path";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, renameSync, unlinkSync } from "node:fs";
import { self } from "./access.js";
import {
  asset,
  check,
  errorText,
  locked,
  now,
  ok,
  random,
  root,
  sleep,
  t,
} from "./common.js";
import { openPage } from "./desktop.js";
import {
  client,
  ownerAction,
  pendingStep,
  transact,
  type Verify,
} from "./engine.js";
import { jobSchema, type Job, type Info } from "./model.js";
import { listen, rpc, type Endpoint } from "./transport.js";
import { Vault } from "./vault.js";
import { queue } from "./tickets.js";
const session = (v: Vault) => join(v.dir, "session-v2.json");
export function endpoint(v: Vault): Endpoint | undefined {
  try {
    const ep = JSON.parse(readFileSync(session(v), "utf8"));
    check(
      Number.isInteger(ep.pid) &&
        ep.pid > 0 &&
        Number.isInteger(ep.rpc) &&
        Number.isInteger(ep.port) &&
        /^[a-f0-9]{64}$/.test(ep.token),
    );
    process.kill(ep.pid, 0);
    return ep;
  } catch {
    return;
  }
}
const address = (e: Endpoint) => "http://127.0.0.1:" + e.port;
class Host {
  v: Vault;
  ep: Endpoint;
  key?: Buffer;
  manual?: Buffer;
  private sid = "";
  private cookie = "";
  private until = 0;
  private timer?: NodeJS.Timeout;
  private links = new Map<string, Info>();
  tty: boolean;
  constructor(v: Vault, ep: Endpoint, tty: boolean) {
    this.v = v;
    this.ep = ep;
    this.tty = tty;
  }
  clear() {
    this.manual?.fill(0);
    this.manual = undefined;
    this.until = 0;
    this.sid = "";
    this.cookie = "";
    clearTimeout(this.timer);
  }
  logout() {
    this.clear();
    this.key?.fill(0);
    this.key = undefined;
  }
  unlock(password: string, browser: boolean) {
    const keys = this.v.keys(password);
    try {
      const verify = transact(
        this.v,
        keys.subarray(0, 32),
        (s) => s.uiVerify,
        true,
      );
      this.logout();
      this.v.setLocked(false);
      this.key = Buffer.from(keys.subarray(0, 32));
      if (browser) {
        this.sid = random();
        this.cookie = random();
        this.until = Date.now() + 86400000;
        this.timer = setTimeout(() => this.clear(), 86400000).unref();
        if (!verify) this.manual = Buffer.from(keys.subarray(32));
      }
    } finally {
      keys.fill(0);
    }
  }
  lock() {
    this.logout();
    this.v.setLocked(true);
    return ok;
  }
  async scoped(j: Job, id: string, verify: Verify, local: boolean) {
    if (local && j.op === "lock" && !j.role) return this.lock();
    if (local && !j.role) {
      for (const [k, i] of this.links)
        if (i.expires <= now()) this.links.delete(k);
      if (j.op === "role.setup") {
        check(this.links.size < 256, "approval queue full");
        const info: Info = {
          id: random(12),
          op: "role.add",
          actor: { id: self },
          setup: true,
          name: "",
          mode: "ask",
          status: "pending",
          expires: now() + 900,
          snapshot: "",
        };
        this.links.set(info.id, info);
        return pendingStep(info);
      }
      if (j.op === "approval.status" && this.links.has(j.ticket!))
        return this.links.get(j.ticket!);
    }
    check(this.key, locked);
    const key = Buffer.from(this.key);
    try {
      return await client(
        this.v,
        key,
        { ...j, noPopup: this.tty || j.noPopup },
        id,
        verify,
      );
    } finally {
      key.fill(0);
    }
  }
  async api(j: Job, auth: string, cookies: string, res: ServerResponse) {
    const cookieName = "keyper_" + this.ep.port;
    if (j.op === "login") {
      try {
        this.unlock(j.password || "", true);
      } catch (e) {
        await sleep(400);
        throw e;
      }
      res.setHeader(
        "Set-Cookie",
        cookieName +
          "=" +
          this.cookie +
          "; Path=/; Max-Age=86400; SameSite=Strict; HttpOnly",
      );
      return { token: this.sid };
    }
    check(
      this.sid &&
        Date.now() < this.until &&
        auth === "Keyper " + this.sid &&
        cookies.split(/;\s*/).includes(cookieName + "=" + this.cookie) &&
        !j.role,
      "authentication required",
    );
    if (j.op === "lock") return this.lock();
    check(this.key, locked);
    const key = this.key;
    if (j.op === "role.setup.open" && j.ticket) {
      const link = this.links.get(j.ticket);
      if (link) {
        try {
          transact(this.v, key, (s) => {
            check(
              !s.access ||
                (s.access.default &&
                  [undefined, "ask"].includes(s.access.default["role.add"])),
            );
            queue(
              s,
              link.actor,
              link.op,
              { op: "role.setup" },
              "ask",
              link.id,
              link.expires,
            );
          });
          this.links.delete(j.ticket);
        } catch (e) {
          link.status = "rejected";
          throw e;
        }
      }
    }
    const keys = j.password
      ? this.v.keys(j.password)
      : Buffer.concat([key, this.manual || Buffer.alloc(0)]);
    try {
      if (j.op === "run" || j.op === "action.request") {
        check(
          j.password || !transact(this.v, key, (s) => s.uiVerify),
          "incorrect password or damaged vault",
        );
        return await client(this.v, keys.subarray(0, 32), {
          ...j,
          password: undefined,
          noPopup: true,
        });
      }
      const data = transact(this.v, key, (s) =>
        ownerAction(
          s,
          j,
          keys,
          {
            owner: true,
            who: self,
            verified: !!j.password,
            browser: true,
            terminal: false,
          },
          !!this.v.meta?.system,
        ),
      );
      if (j.op === "ui.verification") {
        this.manual?.fill(0);
        this.manual = j.verify ? undefined : Buffer.from(keys.subarray(32));
      }
      return data;
    } finally {
      keys.fill(0);
    }
  }
}
export async function serve(
  v: Vault,
  port: number,
  socket: string | undefined,
  tty: boolean,
  show: boolean,
  password?: string,
) {
  check(!endpoint(v), "dashboard already running");
  const ep: Endpoint = {
    pid: process.pid,
    port,
    rpc: 0,
    token: random(),
    control: password ? undefined : random(),
    socket,
  };
  const host = new Host(v, ep, tty);
  if (password) host.unlock(password, false);
  else
    try {
      host.key = v.automatic();
    } catch {}
  let active = 0,
    stopping = false;
  const server = createServer(
    { maxHeaderSize: 16384, headersTimeout: 5000, requestTimeout: 15000 },
    async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; style-src 'self' 'unsafe-inline'",
      );
      try {
        check(
          !stopping &&
            req.headers.host === "127.0.0.1:" + ep.port &&
            (!req.headers.origin || req.headers.origin === address(ep)),
        );
        const path = req.url || "";
        if (path !== "/api") {
          check(
            req.method === "GET" &&
              (path === "/" ||
                /^\/assets\/[a-zA-Z0-9_-]+\.(js|css)$/.test(path)),
          );
          res.setHeader(
            "Content-Type",
            (path === "/"
              ? "text/html"
              : path.endsWith(".css")
                ? "text/css"
                : "text/javascript") + "; charset=utf-8",
          );
          res.end(asset("web/dist" + (path === "/" ? "/index.html" : path)));
          return;
        }
        res.setHeader("Content-Type", "application/json");
        check(
          req.method === "POST" &&
            req.headers["content-type"] === "application/json" &&
            req.headers.origin === address(ep) &&
            active < 12,
        );
        active++;
        try {
          let body = "";
          for await (const part of req.setEncoding("utf8")) {
            body += part;
            check(body.length <= 2 << 20);
          }
          const data = await host.api(
            jobSchema.parse(JSON.parse(body)),
            req.headers.authorization || "",
            req.headers.cookie || "",
            res,
          );
          res.end(JSON.stringify(data));
        } finally {
          active--;
        }
      } catch (e) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: errorText(e) }));
      }
    },
  );
  const close: Array<() => unknown> = [];
  function cleanup() {
    host.logout();
    if (endpoint(v)?.token === ep.token) unlinkSync(session(v));
    for (const fn of close) fn();
    server.close();
  }
  try {
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
    ep.port = (server.address() as { port: number }).port;
    const handle = async (
      j: Job,
      id: string,
      verify: Verify,
      local: boolean,
    ) => {
      check(!stopping);
      if (local && j.op === "control") {
        check(ep.control && j.confirm === ep.control);
        if (j.name === "stop") {
          check(
            !active,
            "dashboard busy; finish active requests and try again",
          );
          stopping = true;
          setTimeout(() => {
            cleanup();
            process.exit(0);
          }, 80);
        }
        return ok;
      }
      active++;
      try {
        return await host.scoped(j, id, verify, local);
      } finally {
        active--;
      }
    };
    close.push(await listen(handle, ep));
    if (socket) close.push(await listen(handle, ep, socket));
    const temp = session(v) + "." + random(8);
    writeFileSync(temp, JSON.stringify(ep), { flag: "wx", mode: 0o600 });
    check(!endpoint(v), "dashboard already running");
    renameSync(temp, session(v));
    process.once("SIGTERM", () => {
      cleanup();
      process.exit(0);
    });
    process.once("SIGINT", () => {
      cleanup();
      process.exit(0);
    });
    console.log(
      "Fine Keyper · " +
        address(ep) +
        "\n" +
        t("Keep this terminal open. Ctrl+C stops the local service."),
    );
    if (show) openPage(address(ep));
  } catch (e) {
    cleanup();
    throw e;
  }
}
export async function dashboard(
  v: Vault,
  op: string,
  port = 17861,
  socket?: string,
  tty = false,
  show = true,
) {
  check(
    ["", "start", "status", "stop"].includes(op) &&
      Number.isInteger(port) &&
      port > 0 &&
      port < 65536,
    "invalid dashboard options",
  );
  let ep = endpoint(v);
  if (!ep && !op) return serve(v, port, socket, tty, show);
  if (!ep && op === "start") {
    const child = spawn(
      process.execPath,
      [
        join(root, "dist/cli.js"),
        "ui",
        "--port",
        String(port),
        "--no-open",
        ...(socket ? ["--socket", socket] : []),
        ...(tty ? ["--terminal"] : []),
      ],
      { detached: true, stdio: "ignore", windowsHide: true },
    );
    child.on("error", () => {});
    child.unref();
    for (let i = 0; i < 100 && !ep && child.exitCode === null; i++) {
      await sleep(80);
      ep = endpoint(v);
    }
    check(ep, "could not start dashboard");
  }
  if (!ep) return { running: false };
  check(
    ep.control,
    "existing service has no dashboard controls; use its terminal",
  );
  if (!op || op === "start")
    check(
      port === ep.port && socket === ep.socket,
      "dashboard already running with different port or socket settings",
    );
  await rpc(ep, {
    op: "control",
    confirm: ep.control,
    name: op === "stop" ? "stop" : "status",
  });
  if (op === "stop") {
    for (let i = 0; i < 80 && endpoint(v)?.token === ep.token; i++)
      await sleep(60);
    check(
      endpoint(v)?.token !== ep.token,
      "cannot verify dashboard; check the original terminal",
    );
    return { running: false };
  }
  if (show && op !== "status") openPage(address(ep));
  return { running: true, url: address(ep), pid: ep.pid };
}
