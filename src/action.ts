import { createHash, createHmac } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { request, Agent } from "node:https";
import { z } from "zod";
import { stringify } from "yaml";
import {
  asset,
  badInput,
  check,
  command,
  fail,
  fieldSchema,
  invalid,
  nameSchema,
  root,
  sha,
  strings,
  win,
  yaml,
  type Fields,
} from "./common.js";

export const providers: Fields = Object.fromEntries(
  readdirSync(join(root, "providers"))
    .filter((f) => f.endsWith(".yaml"))
    .map((f) => {
      const s = asset("providers/" + f);
      return [
        f.slice(0, -5),
        win && f === "command.yaml"
          ? s.replace(
              "/absolute/path/to/trusted-program",
              "C:\\path\\to\\trusted-program.exe",
            )
          : s,
      ];
    }),
);
export const bootstrap = asset("sdk/python/keyper.py");
export function python() {
  for (const exe of win
    ? ["python.exe", "python3.exe"]
    : ["python3", "python"]) {
    const path = command(win ? "where.exe" : "/usr/bin/which", [exe]).split(
      /\r?\n/,
    )[0];
    if (isAbsolute(path) && !path.includes("WindowsApps")) return path;
  }
  return "";
}
const meta = {
  name: nameSchema,
  credential: nameSchema,
  description: z.string().default(""),
};
const http = {
  url: z.string(),
  method: z.enum(["GET", "POST", "DELETE", "PATCH", "PUT"]).default("GET"),
  headers: strings.default({}),
  query: strings.optional(),
  form: strings.optional(),
  json: z.json().optional(),
  basic: z.tuple([z.string(), z.string()]).optional(),
  sign: z
    .strictObject({
      algorithm: z.enum(["sha256", "sha512"]),
      key: fieldSchema,
      message: z.string(),
      encoding: z.enum(["base64", "hex"]).default("hex"),
    })
    .optional(),
  output: z.array(z.string()).optional(),
};
const schema = z.union([
  z.strictObject({ ...meta, ...http, type: z.literal("http") }),
  z.strictObject({
    ...meta,
    ...http,
    type: z.literal("python"),
    script: z.string().min(1),
  }),
  z.strictObject({
    ...meta,
    type: z.literal("python"),
    inject: z.array(fieldSchema).min(1),
    script: z.string().min(1),
  }),
  z.strictObject({
    ...meta,
    type: z.literal("command"),
    program: z.string(),
    args: z.array(z.string()).default([]),
    env: z.record(fieldSchema, z.string()).default({}),
    stdin: z.string().default(""),
  }),
]);
export type Action = z.infer<typeof schema>;
export type HTTP = Extract<Action, { url: string }>;
export function parse(source: string): Action {
  const r = schema.safeParse(yaml(source));
  check(r.success, invalid);
  const a = r.data;
  if ("inject" in a) {
    check(
      new Set(a.inject).size === a.inject.length && a.script.trim(),
      invalid,
    );
  } else if (a.type === "command") {
    check(
      isAbsolute(a.program) &&
        (Object.keys(a.env).length || a.stdin) &&
        ![...a.args, ...Object.values(a.env)].some((v) => v.includes("{{")),
      invalid,
    );
  } else {
    const match = /^https:\/\/([^/?#]+)(\/[^?#]*)?$/.exec(a.url);
    check(
      match &&
        !/[\\{}%@\s]/.test(match[1]) &&
        !/[\\\r\n]/.test(a.url) &&
        !a.url.includes("{{secret.") &&
        !a.url.includes("{{signature}}"),
      "use a fixed HTTPS origin and a separate query map",
    );
    try {
      new URL(a.url);
      check(
        !decodeURIComponent(match[2] || "")
          .split("/")
          .some((p) => p === "." || p === ".."),
        invalid,
      );
    } catch {
      fail(invalid);
    }
    check(
      !(a.form && a.json !== undefined) &&
        !a.sign?.message.includes("{{secret."),
      invalid,
    );
    const seen = new Set();
    for (const key of Object.keys(a.headers)) {
      check(
        /^[A-Za-z][A-Za-z0-9-]*$/.test(key) &&
          !/^(host|content-length|transfer-encoding|connection|upgrade|trailer|proxy-authorization)$/i.test(
            key,
          ) &&
          !seen.has(key.toLowerCase()),
        invalid,
      );
      seen.add(key.toLowerCase());
    }
  }
  return a;
}
export function compose(source: string, script?: string) {
  if (script !== undefined) {
    script =
      script
        .replace(/^\ufeff/, "")
        .replaceAll("\r\n", "\n")
        .trimEnd() + "\n";
    check(script.trim(), "empty Python script");
    source +=
      "\nscript: |2\n  " + script.slice(0, -1).replaceAll("\n", "\n  ") + "\n";
    const a = parse(source);
    check(a.type === "python" && a.script === script, invalid);
  }
  parse(source);
  return source;
}
export function split(source: string) {
  // The editor also sends incomplete YAML before the script has been attached.
  let a: Action;
  try {
    a = parse(source);
  } catch {
    return { source };
  }
  if (a.type !== "python") return { source };
  const separator = source.lastIndexOf("\nscript: |2\n");
  if (separator >= 0) {
    const metadata = source.slice(0, separator);
    try {
      if (compose(metadata, a.script) === source)
        return { source: metadata, script: a.script };
    } catch {
      /* An inline script may precede additional YAML fields. */
    }
  }
  const { script, ...rest } = yaml(source) as Fields;
  return { source: stringify(rest), script };
}
export function describe(source: string) {
  const a = parse(source);
  return {
    action: a.name,
    credential: a.credential,
    type: a.type,
    description: a.description,
    method: "method" in a ? a.method : "",
    target: "url" in a ? a.url : "program" in a ? a.program : "",
    plaintext: a.type === "command" || "inject" in a,
  };
}
export function fingerprint(a: Action, source: string) {
  if (a.type === "http") return sha(source);
  const path = a.type === "command" ? a.program : python();
  check(path, "install Python 3 before approval");
  try {
    check(statSync(path).isFile());
    return createHash("sha256")
      .update(source)
      .update(a.type === "python" ? bootstrap : "")
      .update("\0" + path + "\0")
      .update(readFileSync(path))
      .digest("hex");
  } catch {
    fail("approved executable unavailable");
  }
}
const token = /\{\{(?:(secret|input)\.([a-zA-Z][a-zA-Z0-9_]*)|signature)\}\}/g;
type Inputs = Record<string, unknown>;
export function expand(
  template: string,
  fields: Fields,
  inputs: Inputs = {},
  path = false,
  sig = "",
) {
  check(!template.replace(token, "").includes("{{"), badInput);
  return template.replace(token, (_, type, key) => {
    if (!type) {
      check(sig && !path, badInput);
      return sig;
    }
    const data = type === "input" ? inputs : fields;
    check(
      Object.hasOwn(data, key) &&
        (!path || type === "input") &&
        ["string", "number", "boolean"].includes(typeof data[key]),
      badInput,
    );
    const value = String(data[key]);
    if (!path) return value;
    check(
      value && value !== "." && value !== ".." && !/[\/\\%?#\r\n]/.test(value),
      badInput,
    );
    return encodeURIComponent(value);
  });
}
export function render(a: HTTP, fields: Fields, inputs: Inputs) {
  let sig = "";
  if (a.sign) {
    const s = a.sign;
    check(Object.hasOwn(fields, s.key), badInput);
    sig = createHmac(s.algorithm, fields[s.key])
      .update(expand(s.message, fields, inputs))
      .digest(s.encoding);
  }
  const fill = (v: string) => expand(v, fields, inputs, false, sig);
  function walk(v: unknown): unknown {
    if (typeof v === "string") {
      const k = /^\{\{input\.([A-Za-z]\w*)\}\}$/.exec(v)?.[1];
      return k && Object.hasOwn(inputs, k) ? inputs[k] : fill(v);
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object")
      return Object.fromEntries(
        Object.entries(v).map(([k, x]) => [k, walk(x)]),
      );
    return v;
  }
  const params = (m: Fields) =>
    new URLSearchParams(Object.entries(m).map(([k, v]) => [k, fill(v)]));
  const url = new URL(expand(a.url, {}, inputs, true));
  check(url.origin === new URL(a.url).origin, badInput);
  if (a.query) url.search = params(a.query).toString();
  const headers: Fields = Object.create(null);
  let body: string | undefined;
  if (a.form) {
    body = params(a.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  }
  if (a.json !== undefined) {
    body = JSON.stringify(walk(a.json));
    headers["content-type"] = "application/json";
  }
  check(!body || Buffer.byteLength(body) <= limit, badInput);
  for (const [k, v] of Object.entries(a.headers)) {
    const value = fill(v);
    check(!/[\r\n]/.test(value), badInput);
    headers[k.toLowerCase()] = value;
  }
  if (a.basic)
    headers.authorization =
      "Basic " + Buffer.from(a.basic.map(fill).join(":")).toString("base64");
  return { url, headers, body };
}
export function validate(a: Action, keys: string[]) {
  const fields = Object.fromEntries(keys.map((k) => [k, "placeholder"]));
  if ("inject" in a)
    check(
      a.inject.every((k) => keys.includes(k)),
      "injected field missing from credential",
    );
  else if (a.type === "command") expand(a.stdin, fields);
  else
    render(
      a,
      fields,
      Object.fromEntries(
        [...JSON.stringify(a).matchAll(token)]
          .filter((m) => m[1] === "input")
          .map((m) => [m[2], "input"]),
      ),
    );
}
export const limit = 2 << 20,
  withheld = "output withheld: sensitive data or unsupported response";
export function guard(data: string, fields: Fields) {
  check(Buffer.byteLength(data) <= limit, withheld);
  for (const v of Object.values(fields)) {
    if (!v) continue;
    const b = Buffer.from(v),
      hex = b.toString("hex");
    for (const form of [
      v,
      JSON.stringify(v).slice(1, -1),
      encodeURIComponent(v),
      new URLSearchParams({ v }).toString().slice(2),
      b.toString("base64").replace(/=+$/, ""),
      b.toString("base64url"),
      hex,
      hex.toUpperCase(),
    ])
      check(!data.includes(form), withheld);
  }
}
export async function call(
  a: HTTP,
  fields: Fields,
  inputs: Inputs,
  signal: AbortSignal,
) {
  const { url, headers, body } = render(a, fields, inputs);
  // A fresh HTTPS agent never inherits an environment proxy or follows a redirect.
  const text = await new Promise<string>((resolve, reject) => {
    const req = request(
      url,
      {
        agent: new Agent({
          keepAlive: false,
          minVersion: "TLSv1.2",
          rejectUnauthorized: true,
        }),
        headers,
        method: a.method,
        maxHeaderSize: 65536,
        signal: AbortSignal.any([signal, AbortSignal.timeout(25000)]),
      },
      (res) => {
        const status = res.statusCode || 0;
        res.on("error", reject);
        if (status < 200 || status >= 300) {
          reject(status);
          res.destroy();
          return;
        }
        let n = 0;
        const chunks: Buffer[] = [];
        res.on("data", (b: Buffer) => {
          n += b.length;
          if (n > limit) {
            reject(withheld);
            res.destroy();
          } else chunks.push(b);
        });
        res.on("end", () => resolve(Buffer.concat(chunks).toString()));
      },
    );
    req.on("error", reject);
    req.end(body);
  }).catch((e) =>
    fail(
      typeof e === "number"
        ? "upstream HTTP " + e
        : e === withheld
          ? withheld
          : "HTTP request failed",
    ),
  );
  let out: unknown = text || null;
  try {
    out = JSON.parse(text);
  } catch {}
  if (a.output?.length) {
    const project = (v: unknown) => {
      check(v && typeof v === "object" && !Array.isArray(v), withheld);
      return Object.fromEntries(
        Object.entries(v).filter(([k]) => a.output!.includes(k)),
      );
    };
    out = Array.isArray(out) ? out.map(project) : project(out);
  }
  const safe = JSON.stringify(out);
  guard(safe, fields);
  if (a.basic) check(!safe.includes(headers.authorization.slice(6)), withheld);
  return out;
}
