import {
  cpSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, dirname } from "node:path";
import { homedir } from "node:os";
import { check, random, root, sha } from "./common.js";
const agents = [
  "codex",
  "pi",
  "cursor",
  "antigravity",
  "opencode",
  "dsh",
  "claude",
  "hermes",
];
const path = (agent: string) =>
  join(
    homedir(),
    ["claude", "hermes"].includes(agent) ? "." + agent : ".agents",
    "skills",
    "fine-keyper",
  );
function marker(dir: string) {
  const entries = readdirSync(dir, {
    recursive: true,
    encoding: "utf8",
  }).sort();
  let text = "";
  for (const name of entries) {
    const p = join(dir, name),
      st = lstatSync(p);
    if (st.isDirectory()) continue;
    check(st.isFile());
    if (name !== ".keyper")
      text += name.replaceAll("\\", "/") + ":" + sha(readFileSync(p)) + "\n";
  }
  return "fine-keyper:" + sha(text);
}
function status(dir: string) {
  const st = lstatSync(dir, { throwIfNoEntry: false });
  if (!st) return "absent";
  if (!st.isDirectory()) return "conflict";
  try {
    return marker(dir) === readFileSync(join(dir, ".keyper"), "utf8")
      ? "installed"
      : "modified";
  } catch {
    return "unmanaged";
  }
}
export function skills(op = "status", agent?: string, all = false) {
  check(!agent || agents.includes(agent), "unsupported agent");
  if (op !== "status") {
    check(
      ["install", "uninstall"].includes(op) && !!agent !== all,
      "choose install or uninstall and --agent NAME or --all",
    );
    for (const dir of new Set((agent ? [agent] : agents).map(path))) {
      const state = status(dir);
      check(
        ["absent", "installed"].includes(state),
        "existing skill preserved",
      );
      if (op === "uninstall") {
        if (state === "installed") rmSync(dir, { recursive: true });
        continue;
      }
      mkdirSync(dirname(dir), { recursive: true });
      const tmp = dir + "." + random(8),
        backup = tmp + ".old";
      cpSync(join(root, "skills/fine-keyper"), tmp, { recursive: true });
      writeFileSync(join(tmp, ".keyper"), marker(tmp));
      if (state === "installed") renameSync(dir, backup);
      try {
        renameSync(tmp, dir);
      } catch (e) {
        if (state === "installed") renameSync(backup, dir);
        throw e;
      }
      if (state === "installed") rmSync(backup, { recursive: true });
    }
  }
  const cache = new Map<string, string>();
  return Object.fromEntries(
    agents.map((k) => {
      const dir = path(k);
      if (!cache.has(dir)) cache.set(dir, status(dir));
      return [k, cache.get(dir)];
    }),
  );
}
