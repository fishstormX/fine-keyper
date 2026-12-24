import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { version } from "../dist/common.js";

const dir = mkdtempSync(join(tmpdir(), "keyper-package-"));
const win = process.platform === "win32";
const npm = (...args) =>
  execFileSync(win ? "npm.cmd" : "npm", args, {
    shell: win,
    cwd: process.cwd(),
    encoding: "utf8",
  });
try {
  const [archive] = JSON.parse(
    npm("pack", "--ignore-scripts", "--json", "--pack-destination", dir),
  );
  assert(
    !archive.files.some((f) => /\.go$|\.db|session-v2\.json/.test(f.path)),
  );
  npm(
    "install",
    "--prefix",
    dir,
    "--no-audit",
    "--no-fund",
    "--omit=dev",
    join(dir, archive.filename),
  );
  const pkg = join(dir, "node_modules", "fine-keyper");
  for (const file of [
    "web/dist/index.html",
    "native/dialog.js",
    "native/dialog.ps1",
    "native/pipe.ps1",
    "native/pip.svg",
    "sdk/python/keyper.py",
    "skills/fine-keyper/SKILL.md",
  ]) {
    assert(existsSync(join(pkg, file)), file);
  }
  const require = createRequire(join(pkg, "package.json"));
  assert.equal(typeof require("@napi-rs/keyring").Entry, "function");
  assert.equal(typeof require("@node-rs/argon2").hashRawSync, "function");
  const env = {
    ...process.env,
    KEYPER_HOME: join(dir, "vault"),
    HOME: dir,
    USERPROFILE: dir,
    KEYPER_LANG: "en",
  };
  for (const bin of ["keyper", "fkeyper"]) {
    const cmd = join(dir, "node_modules", ".bin", bin + (win ? ".cmd" : ""));
    const cli = (...args) =>
      execFileSync(cmd, args, { env, cwd: dir, encoding: "utf8", shell: win });
    assert.equal(cli("version").trim(), version);
    assert.equal(JSON.parse(cli("doctor", "--json")).initialized, false);
    assert.equal(JSON.parse(cli("provider", "list", "--json")).length, 6);
  }
  console.log("Installed package passed", archive.filename);
} finally {
  rmSync(dir, { recursive: true, force: true, maxRetries: 4 });
}
