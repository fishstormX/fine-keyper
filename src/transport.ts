import { createConnection, createServer, type Socket } from "node:net";
import { chmodSync, statSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import { once } from "node:events";
import { createHmac, timingSafeEqual } from "node:crypto";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import type { Readable, Writable } from "node:stream";
import {
  check,
  errorText,
  fail,
  mac,
  random,
  shell,
  validName,
  win,
  asset,
} from "./common.js";
import { self } from "./access.js";
import { jobSchema, type Job } from "./model.js";
import type { Verify } from "./engine.js";
export type Endpoint = {
  pid: number;
  port: number;
  rpc: number;
  token: string;
  control?: string;
  socket?: string;
};
type Handler = (
  j: Job,
  id: string,
  verify: Verify,
  local: boolean,
) => Promise<unknown>;
function peerID(socket: Socket) {
  const fd = (socket as unknown as { _handle: { fd: number } })._handle.fd;
  check(Number.isInteger(fd) && fd >= 0);
  const ffi = createRequire(import.meta.url)("koffi") as typeof import("koffi");
  const lib = ffi.load(null);
  if (mac) {
    const uid = Buffer.alloc(4),
      gid = Buffer.alloc(4);
    check(lib.func("int getpeereid(int, void *, void *)")(fd, uid, gid) === 0);
    return String(uid.readUInt32LE());
  }
  check(process.platform === "linux");
  const buf = Buffer.alloc(12),
    len = Buffer.alloc(4);
  len.writeUInt32LE(buf.length);
  check(
    lib.func("int getsockopt(int, int, int, void *, void *)")(
      fd,
      1,
      17,
      buf,
      len,
    ) === 0 && len.readUInt32LE() === 12,
  );
  return String(buf.readUInt32LE(4));
}
const proof = (secret: string, nonce: string) =>
  createHmac("sha256", secret).update(nonce).digest("hex");
class Wire {
  private it: AsyncIterator<Buffer | string>;
  private out: Writable;
  private buffer = "";
  constructor(input: Readable, output: Writable) {
    this.it = input.setEncoding("utf8")[Symbol.asyncIterator]();
    this.out = output;
    output.on("error", () => {});
  }
  write(value: unknown) {
    this.out.write(JSON.stringify(value) + "\n");
  }
  async read(max = 2 << 20) {
    while (!this.buffer.includes("\n")) {
      const n = await this.it.next();
      check(!n.done, "local service unavailable");
      this.buffer += n.value;
      check(Buffer.byteLength(this.buffer) <= max);
    }
    const i = this.buffer.indexOf("\n"),
      line = this.buffer.slice(0, i);
    this.buffer = this.buffer.slice(i + 1);
    return JSON.parse(line);
  }
}
// Authenticate both sides before a local CLI sends payloads to a possibly reused port.
async function handshake(w: Wire, key: string, server: boolean) {
  if (server) {
    const a = await w.read(512),
      b = random();
    check(typeof a === "string");
    w.write({ b, mac: proof(key, "server" + a + b) });
    const reply = await w.read(512);
    check(
      typeof reply === "string" &&
        timingSafeEqual(
          Buffer.from(reply),
          Buffer.from(proof(key, "client" + b + a)),
        ),
    );
  } else {
    const a = random();
    w.write(a);
    const { b, mac } = await w.read(512);
    check(
      typeof b === "string" &&
        typeof mac === "string" &&
        timingSafeEqual(
          Buffer.from(mac),
          Buffer.from(proof(key, "server" + a + b)),
        ),
    );
    w.write(proof(key, "client" + b + a));
  }
}
async function handle(
  w: Wire,
  handler: Handler,
  identify: () => string,
  key?: string,
) {
  try {
    if (key) await handshake(w, key, true);
    const j = jobSchema.parse(await w.read());
    const id = identify();
    check(id && !j.password);
    const data = await handler(
      j,
      id,
      async () => {
        w.write({ check: true });
        return (await w.read(64)) === true;
      },
      !!key,
    );
    w.write({ data });
  } catch (e) {
    w.write({ error: errorText(e) });
  }
}
export async function listen(handler: Handler, ep: Endpoint, peer?: string) {
  if (peer && win) return windowsListener(handler, peer);
  const server = createServer((socket) => {
    socket.on("error", () => {});
    socket.setTimeout(210000, () => socket.destroy());
    handle(
      new Wire(socket, socket),
      handler,
      () => (peer ? peerID(socket) : self),
      peer ? undefined : ep.token,
    ).finally(() => socket.end());
  });
  server.maxConnections = 24;
  if (peer) {
    check(
      isAbsolute(peer) && !(statSync(dirname(peer)).mode & 0o022),
      "use an absolute socket path inside a directory writable only by its owner",
    );
    server.listen(peer);
  } else server.listen(0, "127.0.0.1");
  await once(server, "listening");
  if (peer) chmodSync(peer, 0o666);
  else ep.rpc = (server.address() as { port: number }).port;
  return () => server.close();
}
export async function rpc(target: Endpoint | string, j: Job, verify?: Verify) {
  const peer = typeof target === "string";
  const child = peer && win ? pipeProcess(target, "client") : undefined;
  const socket = child
    ? undefined
    : createConnection(
        peer ? { path: target } : { host: "127.0.0.1", port: target.rpc },
      );
  const timer = setTimeout(() => {
    socket?.destroy();
    child?.kill();
  }, 210000);
  try {
    if (socket) await once(socket, "connect");
    const w = new Wire(child?.stdout || socket!, child?.stdin || socket!);
    if (!peer) await handshake(w, target.token, false);
    w.write({ ...j, checkSource: !!verify });
    let reply = await w.read(16 << 20);
    if (reply.check) {
      w.write(!!verify && (await verify()));
      reply = await w.read(16 << 20);
    }
    if (reply.error) fail(reply.error);
    return reply.data;
  } finally {
    clearTimeout(timer);
    socket?.destroy();
    child?.kill();
  }
}
function pipeProcess(name: string, mode: string) {
  validName(name);
  const p = spawn(
    shell,
    ["-NonInteractive", "-NoProfile", "-Command", asset("native/pipe.ps1")],
    {
      env: { ...process.env, KEYPER_PIPE_NAME: name, KEYPER_PIPE_MODE: mode },
      windowsHide: true,
      stdio: ["pipe", "pipe", "ignore"],
    },
  );
  p.on("error", () => {});
  return p;
}
async function windowsListener(handler: Handler, name: string) {
  // .NET obtains the client's SID after reading its message. No SID from JSON is trusted.
  let closed = false;
  const children = new Set<ReturnType<typeof pipeProcess>>();
  async function accept() {
    const p = pipeProcess(name, "server");
    children.add(p);
    const w = new Wire(p.stdout, p.stdin);
    check((await w.read(512)) === "ready");
    const ready = async () => {
      const id = await w.read(512);
      check(/^S-\d+(-\d+)+$/.test(id));
      if (!closed && children.size < 12) await accept();
      await handle(w, handler, () => id);
      p.stdin.end();
    };
    ready().catch(() => p.kill());
    p.on("close", () => {
      children.delete(p);
      if (!closed && !children.size) accept().catch(() => {});
    });
  }
  await accept();
  return () => {
    closed = true;
    for (const p of children) p.kill();
  };
}
