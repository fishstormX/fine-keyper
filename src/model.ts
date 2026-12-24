import { z } from "zod";
import { fieldSchema, nameSchema, strings, type Fields } from "./common.js";
import type { Access, Actor, Grants, Mode } from "./access.js";
export const item = z.object({
  name: nameSchema,
  mode: z.enum(["manual", "managed"]).default("managed"),
  description: z.string().default(""),
  group: nameSchema.default("default"),
  tags: z.array(z.string()).default([]),
  disabled: z.boolean().default(false),
  fields: z.array(fieldSchema).default([]),
});
export type Item = z.infer<typeof item>;
export type Entry = Item & { updated: string; sealed: string };
export const jobSchema = z.object({
  op: z.string(),
  name: z.string().default(""),
  role: nameSchema.optional(),
  ticket: z
    .string()
    .regex(/^[0-9a-f]{24}$/)
    .optional(),
  updated: z.string().optional(),
  digest: z.string().optional(),
  verify: z.boolean().optional(),
  confirm: z.string().optional(),
  source: z.string().optional(),
  script: z.string().optional(),
  access: z.unknown().optional(),
  roleGrants: strings.optional(),
  confirmIncrease: z.boolean().optional(),
  allowPlaintext: z.boolean().optional(),
  password: z.string().optional(),
  item: item.optional(),
  values: z.record(fieldSchema, z.string()).optional(),
  noPopup: z.boolean().optional(),
  promptSeconds: z.number().int().positive().max(900).optional(),
  checkSource: z.boolean().optional(),
});
export type Job = z.input<typeof jobSchema>;
export type Policy = {
  name: string;
  credential: string;
  host: string;
  path: string;
  method: string;
  field: string;
  header: string;
  disabled: boolean;
};
export type Binding = {
  source: string;
  approved?: string;
  rule?: string;
  requested?: boolean;
  revision?: string;
};
export type Info = {
  id: string;
  actor: Actor;
  op: string;
  name: string;
  status: string;
  snapshot: string;
  expires: number;
  mode?: Mode;
  createdRole?: string;
  ownerInput?: boolean;
  setup?: boolean;
};
export type Ticket = { info: Info; item?: Item; values?: Fields };
export type Decision = {
  name: string;
  status: string;
  ticket?: string;
  digest: string;
  rule?: string;
  next?: string;
  message?: string;
  ownerCommand?: string;
  reviewUrl?: string;
  opened?: boolean;
  prompted?: boolean;
};
export type State = {
  items: Record<string, Entry>;
  groups: string[];
  actions: Record<string, Binding>;
  policies: Record<string, Policy>;
  access: Access | null;
  tickets: Record<string, Ticket>;
  audit: Fields[];
  templates: Fields;
  uiVerify: boolean;
  inboxKey: string;
};
export function record(
  s: State,
  event: string,
  name: string,
  detail: Fields = {},
) {
  s.audit.unshift({ at: new Date().toISOString(), event, name, ...detail });
  s.audit.length = Math.min(500, s.audit.length);
}
