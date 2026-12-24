import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { parseDocument } from "yaml";
import { z } from "zod";
import { execFileSync } from "node:child_process";
export const root = fileURLToPath(new URL("../", import.meta.url));
export const home = resolve(
  process.env.KEYPER_HOME || join(homedir(), ".fine-keyper"),
);
export const asset = (name: string) => readFileSync(join(root, name), "utf8");
export const win = process.platform === "win32",
  mac = process.platform === "darwin";
export const systemDir = join(
  process.env.SystemRoot || "C:\\Windows",
  "System32",
);
export const shell = join(
  systemDir,
  "WindowsPowerShell",
  "v1.0",
  "powershell.exe",
);
export const version = JSON.parse(asset("package.json")).version as string;
function language() {
  let pref = process.env.KEYPER_LANG;
  if (!pref && mac)
    try {
      pref = execFileSync(
        "/usr/bin/defaults",
        ["read", "-g", "AppleLanguages"],
        { encoding: "utf8" },
      ).match(/[a-z]{2}/i)?.[0];
    } catch {}
  return (pref || Intl.DateTimeFormat().resolvedOptions().locale)
    .slice(0, 2)
    .toLowerCase();
}
const lang = language();
const messages: Record<string, string> = [
  "zh",
  "es",
  "ja",
  "ko",
  "fr",
].includes(lang)
  ? JSON.parse(asset("i18n/" + lang + ".json"))
  : {};
export const t = (s: string, ...args: string[]) =>
  (Object.hasOwn(messages, s) ? messages[s] : s).replace(
    /%s/g,
    () => args.shift() ?? "",
  );
export const random = (bytes = 32) => randomBytes(bytes).toString("hex");
export const sha = (s: string | Buffer) =>
  createHash("sha256").update(s).digest("hex");
export const digest = (v: unknown) => sha(JSON.stringify(v));
export const now = () => Math.floor(Date.now() / 1000);
export const denied = "permission denied",
  locked = "vault locked: run keyper unlock",
  stale = "approval expired or changed; request again",
  badPassword = "incorrect password or damaged vault",
  invalid = "invalid action: check YAML and required fields",
  badInput = "missing input, secret field or invalid template";
export class PublicError extends Error {}
export function fail(message: string): never {
  throw new PublicError(message);
}
export function check(value: unknown, message = denied): asserts value {
  if (!value) fail(message);
}
export function errorText(err: unknown) {
  return err instanceof PublicError ? err.message : "operation failed";
}
export const nameSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/)
  .refine((x) => !(x in Object.prototype));
export const fieldSchema = z
  .string()
  .regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/)
  .refine((x) => !(x in Object.prototype));
export function validName(name: string) {
  check(
    nameSchema.safeParse(name).success,
    "invalid name: use letters, digits, dot, underscore or dash (1-64)",
  );
  return name;
}
export const strings = z.record(z.string(), z.string());
export type Fields = Record<string, string>;
export function yaml(source: string, msg = invalid): unknown {
  check(
    typeof source === "string" &&
      Buffer.byteLength(source) <= 262144 &&
      !/\r(?!\n)|[\x1b\u202d\u202e\u2066-\u2069]/.test(source),
    msg,
  );
  try {
    const d = parseDocument(source, { strict: true, uniqueKeys: true });
    if (!d.errors.length && !d.warnings.length)
      return d.toJS({ maxAliasCount: 0 });
  } catch {}
  fail(msg);
}
export const ok = { ok: true };
export const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));
export function file(path: string) {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return fail("cannot read file");
  }
}
export function command(exe: string, args: string[], input?: string) {
  try {
    return execFileSync(exe, args, {
      encoding: "utf8",
      input,
      stdio: ["pipe", "pipe", "ignore"],
      timeout: 5000,
      windowsHide: true,
    }).trim();
  } catch {
    return "";
  }
}
