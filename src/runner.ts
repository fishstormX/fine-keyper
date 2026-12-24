import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import {
  bootstrap,
  call,
  expand,
  guard,
  limit,
  python,
  withheld,
  type Action,
} from "./action.js";
import { check, fail, PublicError, win, type Fields } from "./common.js";

const programError =
  "action failed: check the approved program, inputs or runtime";
async function child(
  a: Exclude<Action, { type: "http" }>,
  fields: Fields,
  inputs: Fields,
  signal: AbortSignal,
) {
  const cmd = a.type === "command";
  const env: Fields = win ? { SystemRoot: process.env.SystemRoot! } : {};
  if (cmd) {
    check(
      !Object.keys(inputs).length,
      "fixed commands do not accept runtime arguments",
    );
    Object.assign(env, a.env);
  }
  const payload = cmd
    ? expand(a.stdin, fields)
    : JSON.stringify({
        source: a.script,
        inputs,
        secrets:
          "inject" in a
            ? Object.fromEntries(a.inject.map((k) => [k, fields[k]]))
            : undefined,
      }) + "\n";
  if ("inject" in a)
    check(
      !Object.hasOwn(inputs, "secrets"),
      "secrets is reserved for trusted Python actions",
    );
  const cwd = mkdtempSync(join(tmpdir(), "keyper-run-"));
  try {
    const c = spawn(
      cmd ? a.program : python(),
      cmd ? a.args : ["-I", "-S", "-X", "utf8", "-c", bootstrap],
      {
        cwd,
        env,
        windowsHide: true,
        signal,
        killSignal: "SIGKILL",
        stdio: ["pipe", "pipe", "ignore"],
      },
    );
    const done = once(c, "exit").catch(() => [1]);
    c.stdin.on("error", () => {});
    const abort = () => c.stdout.destroy();
    signal.addEventListener("abort", abort, { once: true });
    try {
      if (cmd) c.stdin.end(payload);
      else c.stdin.write(payload);
      let buf = "",
        n = 0,
        finished = false,
        result: unknown;
      for await (const chunk of c.stdout.setEncoding("utf8")) {
        buf += chunk;
        check(Buffer.byteLength(buf) <= limit, withheld);
        if (cmd) continue;
        while (buf.includes("\n")) {
          const idx = buf.indexOf("\n"),
            line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          check(!finished, programError);
          const msg = JSON.parse(line);
          if (Object.hasOwn(msg, "result")) {
            finished = true;
            result = msg.result;
            c.stdin.end();
            continue;
          }
          check(
            !("inject" in a) &&
              ++n <= 20 &&
              msg.request &&
              typeof msg.request === "object" &&
              !Array.isArray(msg.request),
            programError,
          );
          const response = await call(a, fields, msg.request, signal);
          c.stdin.write(JSON.stringify({ result: response }) + "\n");
        }
      }
      check((await done)[0] === 0 && !signal.aborted, programError);
      if (cmd) {
        guard(buf, fields);
        try {
          guard(JSON.stringify(JSON.parse(buf)), fields);
        } catch (e) {
          if (e instanceof PublicError) throw e;
        }
        return buf;
      }
      check(finished && !buf, programError);
      return result;
    } finally {
      signal.removeEventListener("abort", abort);
      c.stdin.destroy();
      c.stdout.destroy();
      if (c.exitCode === null) c.kill("SIGKILL");
    }
  } catch (e) {
    if (e instanceof PublicError) throw e;
    fail(programError);
  } finally {
    rmSync(cwd, { recursive: true, force: true, maxRetries: 3 });
  }
}
export async function execute(a: Action, fields: Fields, inputs: Fields) {
  const signal = AbortSignal.timeout(60000);
  const out = await (a.type === "http"
    ? call(a, fields, inputs, signal)
    : child(a, fields, inputs, signal));
  guard(JSON.stringify(out), fields);
  return out;
}
