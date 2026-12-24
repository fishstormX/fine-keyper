import { spawn, type SpawnOptionsWithStdioTuple } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import {
  asset,
  check,
  command,
  fail,
  mac,
  shell,
  systemDir,
  t,
  win,
} from "./common.js";
import { windowsDesktop, windowsDialogArgs } from "./windows.js";
import { account } from "./access.js";
import { expand, parse, providers } from "./action.js";
import type { inspect } from "./tickets.js";

export const remote = !!(
  process.env.SSH_CLIENT ||
  process.env.SSH_CONNECTION ||
  process.env.SSH_TTY ||
  process.env.SSH_ORIGINAL_COMMAND
);
const zen = "/usr/bin/zenity";
function desktop() {
  if (remote) return false;
  if (mac) return command("/bin/launchctl", ["managername"]) === "Aqua";
  if (win) return windowsDesktop() === "ready";
  return !!(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
}
export function openPage(url: string) {
  if (
    !/^http:\/\/127\.0\.0\.1:\d+(\/#(new-role|new-credential|role-request)=[a-f0-9]{24})?$/.test(
      url,
    ) ||
    !desktop()
  )
    return false;
  const exe = win
    ? join(systemDir, "rundll32.exe")
    : mac
      ? "/usr/bin/open"
      : "/usr/bin/xdg-open";
  if (!existsSync(exe)) return false;
  const p = spawn(exe, win ? ["url.dll,FileProtocolHandler", url] : [url], {
    detached: true,
    stdio: "ignore",
    windowsHide: false,
  });
  p.on("error", () => {});
  p.unref();
  return !!p.pid;
}
type Dialog = {
  prompt?: string;
  confirm?: boolean;
  title?: string;
  summary?: string;
  review?: string;
  approve?: string;
};
type Reply = { choice: string; values?: string[] };
const labels = Object.fromEntries(
  [
    "Details",
    "Hide details",
    "Later",
    "Approve",
    "Reject",
    "OK",
    "Cancel",
    "Value",
    "Confirm",
    "New vault password",
    "Confirm password",
    "Hidden input",
    "Click to enter securely",
  ].map((k) => [k, t(k)]),
);
export function windowsDialogStatus(tty: boolean) {
  if (!win) return;
  if (remote) return "ssh";
  if (tty) return "terminal";
  const status = windowsDesktop();
  if (status !== "ready") return status;
  if (!existsSync(shell)) return "powershell_missing";
  try {
    const result = command(
      shell,
      windowsDialogArgs(),
      JSON.stringify({
        probe: true,
        prompt: "Fine Keyper",
        confirm: true,
        labels,
      }),
    );
    if (result === "ready") return "ready";
  } catch {}
  return "dialog_helper_failed";
}
export function dialogOptions(
  deadline: number,
): SpawnOptionsWithStdioTuple<"pipe", "pipe", "ignore"> {
  return {
    timeout: Math.max(1, deadline - Date.now()),
    killSignal: "SIGKILL",
    // SW_HIDE can leave a successfully created WinForms dialog invisible.
    windowsHide: false,
    cwd: win ? systemDir : undefined,
    stdio: ["pipe", "pipe", "ignore"],
    env: mac ? { PATH: "/usr/bin:/bin", HOME: process.env.HOME } : process.env,
  };
}
export async function dialog(
  q: Dialog,
  deadline = Date.now() + 120000,
): Promise<Reply | undefined> {
  if (!desktop() || deadline <= Date.now()) return;
  function run(exe: string, args: string[], data: string) {
    return new Promise<{ code: number | null; raw: string } | undefined>(
      (resolve) => {
        const child = spawn(exe, args, dialogOptions(deadline));
        let raw = "";
        child.stdout.setEncoding("utf8").on("data", (s) => {
          raw += s;
          if (raw.length > 262144) child.kill();
        });
        child.stdin.on("error", () => {});
        child.stdin.end(data);
        child.on("error", () => resolve(undefined));
        child.on("close", (code) => resolve({ code, raw }));
      },
    );
  }
  if (mac || win) {
    const result = await run(
      mac ? "/usr/bin/osascript" : shell,
      mac
        ? ["-l", "JavaScript", "-e", asset("native/dialog.js")]
        : windowsDialogArgs(),
      JSON.stringify({
        ...q,
        icon: mac ? asset("native/pip.svg") : undefined,
        labels: { ...labels, Approve: q.approve || labels.Approve },
      }),
    );
    if (result?.code === null) return { choice: "cancel" };
    if (result?.code !== 0) return;
    try {
      return JSON.parse(result.raw);
    } catch {
      return;
    }
  }
  if (!existsSync(zen)) return;
  if (q.prompt) {
    const values = [];
    for (const prompt of q.confirm
      ? [q.prompt, t("Confirm password")]
      : [q.prompt]) {
      const r = await run(
        zen,
        ["--password", "--title=Fine Keyper · " + prompt],
        "",
      );
      if (!r || r.code !== 0) return { choice: "cancel" };
      values.push(r.raw.replace(/\n$/, ""));
    }
    return { choice: "input", values };
  }
  let expanded = false;
  while (Date.now() < deadline) {
    const toggle = t(expanded ? "Hide details" : "Details");
    const r = await run(
      zen,
      [
        "--text-info",
        "--title=Fine Keyper",
        "--width=620",
        "--height=" + (expanded ? "560" : "280"),
        "--ok-label=" + t("Later"),
        "--cancel-label=" + t("Cancel"),
        "--extra-button=" + toggle,
        "--extra-button=" + t("Reject"),
        "--extra-button=" + q.approve,
      ],
      q.title + "\n\n" + q.summary + (expanded ? "\n\n" + q.review : ""),
    );
    if (!r) return;
    const answer = r.raw.trim();
    if (answer === toggle) {
      expanded = !expanded;
      continue;
    }
    return {
      choice:
        answer === q.approve
          ? "approve"
          : answer === t("Reject")
            ? "reject"
            : "later",
    };
  }
  return { choice: "later" };
}
export async function terminal(prompt: string, hidden = false) {
  check(
    process.stdin.isTTY,
    "interactive terminal required; use keyper ui for local entry",
  );
  process.stderr.write(prompt + " ");
  const output = hidden
    ? new Writable({
        write(_c, _e, cb) {
          cb();
        },
      })
    : process.stderr;
  const rl = createInterface({
    input: process.stdin,
    output,
    terminal: true,
    historySize: 0,
  });
  const ac = new AbortController();
  rl.on("SIGINT", () => ac.abort());
  rl.on("close", () => ac.abort());
  try {
    return await rl.question("", { signal: ac.signal });
  } catch {
    fail("input cancelled or empty");
  } finally {
    rl.close();
    process.stdin.pause();
    if (hidden) process.stderr.write("\n");
  }
}
export async function secret(
  prompt: string,
  tty = false,
  confirm = false,
  only = false,
) {
  const reply = tty ? undefined : await dialog({ prompt, confirm });
  if (reply)
    check(
      reply.choice === "input" && reply.values?.length,
      "secure input cancelled",
    );
  else
    check(
      !only,
      "No secure window is available. The owner must run keyper init in a private terminal.",
    );
  const first = reply ? reply.values![0] : await terminal(prompt, true);
  check(first, "input cancelled or empty");
  if (confirm)
    check(
      first ===
        (reply
          ? reply.values![1]
          : await terminal(t("Confirm password"), true)),
      "passwords do not match",
    );
  return first;
}
export function reviewDialog(view: ReturnType<typeof inspect>) {
  const r = view.review;
  if (!r || r.type !== "http") return;
  const a = parse(r.source);
  if (a.type !== "http") return;
  const person = account(view.actor.id) || t("Unknown account"),
    role = view.actor.role || t("Default role");
  const target =
    view.op === "key.use" ? expand(a.url, {}, view.inputs, true) : a.url;
  const clean = (s: string) =>
    s
      .replace(/[\p{C}\s]+/gu, " ")
      .trim()
      .slice(0, 180);
  const desc = Object.values(providers).some(
    (s) => parse(s).description === a.description,
  )
    ? t(a.description)
    : a.description;
  return {
    title: t("Fine Keyper — Allow this call?"),
    approve: t(view.op === "key.use" ? "Allow once" : "Allow future calls"),
    summary: [
      t("Requesting role: %s", clean(person) + "." + role),
      t("Action: %s", a.name) + "        " + t("Credential: %s", a.credential),
      t(
        "Description: %s",
        clean(desc) || t("No description. Check the request details."),
      ),
      t("Request: %s", a.method + " " + target),
    ].join("\n"),
    review: [
      t("System account") + " " + person + " · " + t("Model role") + " " + role,
      t("System user ID") + " (" + (win ? "SID" : "UID") + ") " + view.actor.id,
      t("This action can send data or make changes."),
      t("Inputs") + " " + JSON.stringify(view.inputs || {}, null, 2),
      "SHA-256 " + r.digest,
      t("Ticket") + " " + view.id,
      t("Source"),
      r.source,
    ].join("\n"),
  };
}
