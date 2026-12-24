import { userInfo } from "node:os";
import { z } from "zod";
import {
  check,
  command,
  denied,
  fail,
  nameSchema,
  shell,
  win,
  type Fields,
} from "./common.js";
function resolveUser(name: string) {
  if (win)
    return command(
      shell,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        name === "self"
          ? "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"
          : "([Security.Principal.NTAccount]::new([Console]::In.ReadToEnd())).Translate([Security.Principal.SecurityIdentifier]).Value",
      ],
      name,
    );
  return name === "self"
    ? String(process.getuid!())
    : command("/usr/bin/id", ["-u", "--", name]);
}
export const self = resolveUser("self");
export function account(id: string) {
  if (id === self) return userInfo().username;
  if (win && /^S-\d+(-\d+)+$/.test(id))
    return command(
      shell,
      [
        "-NoProfile",
        "-Command",
        "([Security.Principal.SecurityIdentifier]::new([Console]::In.ReadToEnd())).Translate([Security.Principal.NTAccount]).Value",
      ],
      id,
    );
  return /^\d+$/.test(id) ? command("/usr/bin/id", ["-nu", id]) : "";
}
export const operations = [
  "action.add",
  "action.delete",
  "action.disable",
  "key.add",
  "key.update",
  "key.delete",
  "key.enable",
  "key.disable",
  "key.use",
  "role.add",
] as const;
export const levels = ["deny", "ask", "ask_no_password", "allow"] as const;
export type Mode = (typeof levels)[number];
export type Grants = Record<string, Mode>;
export const defaults: Grants = {
  "key.use": "allow",
  "action.add": "ask_no_password",
};
export type Actor = { id: string; role?: string };
const grantSchema = z
  .record(
    z.string().refine((k) => operations.some((op) => k === op)),
    z.enum(levels),
  )
  .refine((g) => !Object.hasOwn(g, ""));
const rules = z.strictObject({
  default: grantSchema.optional(),
  roles: z.record(nameSchema, grantSchema).default({}),
  users: z
    .record(
      z.string().min(1).max(256),
      z.strictObject({
        permissions: grantSchema,
        roles: z.array(nameSchema).default([]),
        reviewer: z.boolean().default(false),
        require_role: z.boolean().default(false),
      }),
    )
    .optional(),
});
export type Access = z.infer<typeof rules> & { ids: Fields };
export const exceeds = (g: Grants, base: Grants) =>
  operations.some(
    (k) => levels.indexOf(g[k] ?? "deny") > levels.indexOf(base[k] ?? "deny"),
  );
export function resolveAccess(config: unknown): Access {
  const r = rules.safeParse(config);
  check(
    r.success && self,
    "invalid access YAML: specify default and optional roles",
  );
  const c = r.data,
    ids: Fields = {};
  check(!!c.default !== !!Object.keys(c.users ?? {}).length, denied);
  for (const g of [
    ...Object.values(c.roles),
    c.default,
    ...Object.values(c.users ?? {}).map((u) => u.permissions),
  ]) {
    if (g?.["role.add"] && g["role.add"] !== "deny")
      check(
        c.default && g["role.add"] === "ask",
        "role.add requires default-based access and only accepts deny or ask",
      );
  }
  if (c.default) {
    ids[self] = "self";
    for (const [role, g] of Object.entries(c.roles))
      check(
        !exceeds(g, c.default),
        "permission exceeds default or is invalid: " + role,
      );
  } else {
    for (const [name, u] of Object.entries(c.users!)) {
      check(!u.require_role || (u.roles.length && !u.reviewer), denied);
      check(
        u.roles.every((k) => Object.hasOwn(c.roles, k)) &&
          !/[\r\n\0]/.test(name) &&
          !(name in Object.prototype),
      );
      const id = resolveUser(name);
      check(id && !ids[id], "cannot resolve local OS user");
      ids[id] = name;
    }
  }
  return { ...c, ids };
}
export function rights(c: Access | null, a: Actor) {
  check(a.id && (c ? Object.hasOwn(c.ids, a.id) : a.id === self));
  const user = c?.ids[a.id] ?? "self";
  const u = c?.users?.[user],
    base = c?.default ?? u?.permissions ?? defaults;
  if (u) check(a.role ? u.roles.includes(a.role) : !u.require_role);
  const g = a.role ? c?.roles[a.role] : base;
  check(g && (!a.role || (c && Object.hasOwn(c.roles, a.role))));
  const permissions: Grants = { "key.read": "deny" };
  for (const op of operations)
    permissions[op] =
      levels[
        Math.min(
          levels.indexOf(g[op] ?? "deny"),
          levels.indexOf(base[op] ?? "deny"),
        )
      ] ?? "deny";
  return {
    ...a,
    user,
    configured: !!c,
    reviewer: !!u?.reviewer && !a.role,
    permissions,
  };
}
export function namedRoles(c: Access | null, id: string) {
  check(id && (c ? Object.hasOwn(c.ids, id) : id === self));
  const names = c?.users?.[c.ids[id]]?.roles ?? Object.keys(c?.roles ?? {});
  return Object.fromEntries(
    names.map((role) => [role, rights(c, { id, role }).permissions]),
  );
}
export function increases(before: Access | null, after: Access | null) {
  if (after?.users) return true;
  for (const role of ["", ...Object.keys(after?.roles ?? {})]) {
    let old: Grants = {};
    try {
      old = rights(before, { id: self, role }).permissions;
    } catch {}
    if (exceeds(rights(after, { id: self, role }).permissions, old))
      return true;
  }
  return false;
}
