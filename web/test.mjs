import { chromium } from "playwright";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { once } from "node:events";
import assert from "node:assert/strict";

const dir = mkdtempSync(join(tmpdir(), "keyper-e2e-"));
const bin = join(dir, process.platform === "win32" ? "keyper.exe" : "keyper");
const vault = join(dir, "vault");
const env = { ...process.env, KEYPER_HOME: vault };
const pw = "keyper-demo-only-2026";
const fake = "fictional-credential-for-e2e";
const cli = (...args) => execFileSync(bin, args, { env, encoding: "utf8" });
let browser, service;
try {
  execFileSync(
    "go",
    ["test", "-count=1", "-run", "^TestCreateBrowserFixture$", "."],
    { env: { ...env, KEYPER_NEW_TEST_DIR: vault } },
  );
  execFileSync("go", ["build", "-o", bin, "."]);
  const ui = (op) => JSON.parse(cli("ui", op, "--json"));
  assert.deepEqual(ui("status"), { running: false });
  try {
    const started = ui("start");
    assert.deepEqual(Object.keys(started).sort(), ["pid", "running", "url"]);
    assert.equal(started.running, true);
    assert.match(started.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.ok(started.pid > 0);
    assert.deepEqual(ui("status"), started);
    assert.deepEqual(ui("start"), started);
    const page = await fetch(started.url);
    assert.equal(page.status, 200);
    await page.text();
    assert.deepEqual(ui("stop"), { running: false });
    assert.deepEqual(ui("status"), { running: false });
    assert.equal(ui("start").running, true);
  } finally {
    ui("stop");
  }
  assert.deepEqual(ui("stop"), { running: false });
  service = spawn(bin, ["ui"], { env, stdio: ["ignore", "pipe", "inherit"] });
  const address = await Promise.race([
    once(service.stdout, "data").then(
      ([x]) => x.toString().match(/http:\/\/127\.0\.0\.1:\d+/)[0],
    ),
    once(service, "exit").then(() => {
      throw Error("server failed");
    }),
  ]);
  browser = await chromium.launch({
    channel: process.env.CHROME_CHANNEL || undefined,
  });
  const locales = [
    ["en-US", "en", "Unlock your vault"],
    ["zh-CN", "zh-CN", "解锁保险箱"],
    ["ja-JP", "ja", "保管庫のロックを解除"],
    ["ko-KR", "ko", "금고 잠금 해제"],
    ["es-MX", "es", "Desbloquea tu bóveda"],
    ["fr-CA", "fr", "Déverrouiller le coffre"],
    ["de-DE", "en", "Unlock your vault"],
  ];
  for (const [locale, language, heading] of locales) {
    const preview = await browser.newPage({
      locale,
      viewport: { width: 390, height: 844 },
    });
    preview.setDefaultTimeout(6500);
    await preview.goto(address);
    await preview.getByRole("heading", { name: heading }).waitFor();
    await preview.locator(`html[lang="${language}"]`).waitFor();
    const picker = preview.locator(".language-picker select");
    assert.equal(await picker.inputValue(), "auto");
    if (language === "fr") {
      await preview.locator("[name=password]").fill("invalid-test-value");
      await preview.getByRole("button", { name: "Déverrouiller" }).click();
      await preview
        .getByText("Mot de passe incorrect ou coffre endommagé")
        .waitFor();
      await picker.selectOption("ja");
      await preview.reload();
      await preview
        .getByRole("heading", { name: "保管庫のロックを解除" })
        .waitFor();
      await picker.selectOption("auto");
      await preview.getByRole("heading", { name: heading }).waitFor();
    }
    assert(
      await preview.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      locale,
    );
    await preview.close();
  }
  const page = await browser.newPage({
    locale: "en-US",
    viewport: { width: 1240, height: 810 },
  });
  page.setDefaultTimeout(6500);
  const button = (name) => page.getByRole("button", { name, exact: true });
  const click = async (name) => button(name).first().click();
  const field = (name, value) =>
    page.locator('[name="' + name + '"]').fill(value);
  const dialog = page.getByRole("dialog");
  const confirm = async (name) => {
    await field("password", pw);
    await dialog.getByRole("button", { name, exact: true }).click();
  };
  await page.goto(address);
  const isLocked = () => JSON.parse(cli("doctor", "--json")).locked;
  assert.equal(isLocked(), true);
  await field("password", pw);
  await click("Unlock");
  await button("Add credential").first().waitFor();
  assert.equal(isLocked(), false);
  const add = async (name, mode, desc, tags) => {
    await click("Add credential");
    await field("name", name);
    await page.locator("[name=mode]").selectOption(mode);
    await field("description", desc);
    await field("tags", tags);
    await field("value0", fake);
    await confirm("Add credential");
    await dialog.waitFor({ state: "hidden" });
  };
  await add(
    "github",
    "managed",
    "Read pull requests and project activity",
    "work,api",
  );
  await add(
    "design-library",
    "manual",
    "Access the design asset library",
    "design",
  );
  await add(
    "cloud-staging",
    "managed",
    "Sign requests to the staging gateway",
    "ops,staging",
  );
  await add(
    "openai",
    "managed",
    "List available models for the team",
    "ai,team",
  );
  assert.equal(await button("Reveal").count(), 1);
  assert(!cli("list", "--json").includes(fake));
  assert(
    !(await page
      .locator("body")
      .innerText()
      .then((s) => s.includes(fake))),
  );
  if (process.argv.includes("--screenshots")) {
    mkdirSync("docs/images", { recursive: true });
    await page.screenshot({ path: "docs/images/credentials.png" });
  }
  await click("Reveal");
  await confirm("Reveal manual credential");
  await page.getByText(fake, { exact: false }).waitFor();
  await click("Close");
  const sessionClick = async (name) => {
    assert.equal(await dialog.locator("[name=password]").count(), 0);
    await dialog.getByRole("button", { name, exact: true }).click();
  };
  const tab = async (name) =>
    page
      .locator("nav button")
      .filter({ hasText: new RegExp("^" + name) })
      .click();
  await tab("Templates");
  await page
    .locator("article")
    .filter({ hasText: "api.github.com" })
    .first()
    .getByRole("button")
    .click();
  await sessionClick("Save action draft");
  await dialog.waitFor({ state: "hidden" });
  await tab("Pending actions");
  await click("Review");
  await sessionClick("Review and approve");
  await page.getByText("No actions awaiting review.").waitFor();
  await tab("Actions");
  await page.getByText("Approved", { exact: true }).waitFor();
  assert.equal(
    JSON.parse(cli("action", "list", "--json"))["github.example"].approved,
    true,
  );
  const file = join(dir, "demo.yaml");
  const source = cli("provider", "show", "github").replace(
    "github.example",
    "demo.yaml",
  );
  writeFileSync(file, source);
  await click("New action");
  await dialog.locator("input[type=file]").setInputFiles(file);
  await page.waitForFunction(() =>
    document.querySelector("textarea")?.value.includes("demo.yaml"),
  );
  await sessionClick("Save action draft");
  await dialog.waitFor({ state: "hidden" });
  await tab("Pending actions");
  await click("Review");
  assert.equal(await dialog.locator("pre").textContent(), source);
  await sessionClick("Review and approve");
  await page.getByText("No actions awaiting review.").waitFor();
  assert.equal(
    JSON.parse(cli("action", "list", "--json"))["demo.yaml"].approved,
    true,
  );
  writeFileSync(file, source.replace("demo.yaml", "agent.request"));
  const proposal = JSON.parse(
    cli("action", "request", file, "--json", "--terminal"),
  );
  assert.equal(proposal.status, "pending");
  await click("Refresh");
  await click("Review");
  await sessionClick("Review and approve");
  await page.getByText("No actions awaiting review.").waitFor();
  assert.equal(
    JSON.parse(cli("action", "list", "--json"))["agent.request"].approved,
    true,
  );
  assert.equal(
    JSON.parse(cli("approvals", "status", proposal.ticket, "--json")).status,
    "approved",
  );
  await tab("Actions");
  if (JSON.parse(cli("doctor", "--json")).python) {
    await click("New action");

    await field(
      "source",
      [
        "name: local.python",
        "type: python",
        "credential: github",
        "inject: [token]",
        "script: |",
        "  def main(*, secrets):",
        "      return sorted(secrets)",
      ].join("\n"),
    );
    await sessionClick("Save action draft");
    await dialog.waitFor({ state: "hidden" });
    await click("Review");
    await dialog
      .getByText("keyper action approve local.python --allow-plaintext")
      .waitFor();
    assert.equal(
      await dialog.getByRole("button", { name: "Review and approve" }).count(),
      0,
    );
    const status = JSON.parse(cli("action", "list", "--json"))["local.python"];
    assert.equal(status.plaintext, true);
    assert.equal(status.approved, false);
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
  }
  await click("New action");
  const metadata =
    "name: split.python\ntype: python\ncredential: github\nurl: https://api.github.com/user\n";
  const script =
    "from keyper import client\n\ndef main():\n    return client.request()\n";
  await field("source", metadata);
  await click("Attach Python script");
  const py = join(dir, "action.py");
  writeFileSync(py, script);
  await page.locator("input[accept='.py']").setInputFiles(py);
  await page.waitForFunction(() =>
    document
      .querySelector("[name=script]")
      ?.value.includes("return client.request()"),
  );
  await sessionClick("Save action draft");
  await dialog.waitFor({ state: "hidden" });
  await page
    .locator("article")
    .filter({ hasText: "split.python" })
    .getByRole("button", { name: "Edit" })
    .click();
  await page.locator("[name=script]").waitFor();
  assert.equal(await page.locator("[name=script]").inputValue(), script);
  assert.equal(await page.locator("[name=source]").inputValue(), metadata);
  await click("Close");

  await tab("Settings");
  await page.getByText("Default access", { exact: true }).waitFor();
  const addSubject = async (type, name) => {
    await click(type);
    await field("subject", name);
    await click("Add");
    await page.locator(".access-body h3").filter({ hasText: name }).waitFor();
  };
  const grant = (op, level) =>
    page
      .locator(`[data-operation="${op}"] [data-mode="${level}"]`)
      .first()
      .click();
  await grant("key.delete", "ask");
  await grant("action.add", "allow");
  const includeRoot = process.platform !== "win32" && process.getuid() !== 0;
  if (includeRoot) {
    await addSubject("Add user", "root");
    await grant("action.add", "ask");
    await grant("key.use", "allow");
    await page.getByLabel("Reviewer", { exact: true }).check();
  }
  await addSubject("Add role", "codex");
  await page
    .locator(".assignments")
    .getByRole("button", { name: "self" })
    .click();
  await grant("action.add", "ask");
  await grant("key.use", "ask");
  await grant("key.delete", "allow");
  assert.equal(
    await page
      .locator("[data-operation='key.delete'] .actual")
      .getAttribute("data-mode"),
    "ask",
  );
  await page.locator(".subject").filter({ hasText: "self" }).click();
  await page.getByLabel("Require a role", { exact: true }).check();
  await click("Review changes");
  await dialog.getByText("Apply permissions").waitFor();
  if (includeRoot)
    await dialog.getByText("root · 0", { exact: true }).waitFor();
  await field("password", "invalid-test-value");
  await click("Apply permissions");
  await dialog.getByRole("alert").waitFor();
  assert.equal(JSON.parse(cli("permissions", "--json")).configured, false);
  await confirm("Apply permissions");
  await page.getByText("Access settings saved").waitFor();
  const permissions = JSON.parse(
    cli("--role", "codex", "permissions", "--json"),
  ).permissions;
  assert.equal(permissions["key.use"], "ask");
  assert.equal(permissions["key.delete"], "ask");
  assert.equal(permissions["action.add"], "ask");
  assert.equal(permissions["key.read"], "deny");
  const deletion = JSON.parse(
    cli("--role", "codex", "delete", "cloud-staging", "--terminal", "--json"),
  );
  assert.equal(deletion.status, "pending");
  assert.ok(deletion.ticket);
  await tab("Credentials");
  await tab("Settings");
  await page.getByText("Configured", { exact: true }).waitFor();
  await page.locator(".subject").filter({ hasText: "codex" }).click();
  await grant("key.add", "ask");
  await grant("key.add", "deny");
  assert.equal(await button("Review changes").isDisabled(), true);
  assert.equal(
    await page
      .locator("[data-operation='key.use'] [aria-pressed=true]")
      .getAttribute("data-mode"),
    "ask",
  );
  await page.locator("header .language-picker select").selectOption("zh");
  await page.getByText("权限与审批", { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  for (const [, language] of locales.slice(0, 6)) {
    await page
      .locator("header .language-picker select")
      .selectOption(language.split("-")[0]);
    await page.locator(`html[lang="${language}"]`).waitFor();
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      language,
    );
  }
  await page.locator("header .language-picker select").selectOption("zh");
  await click("主题");
  await click("恢复默认");
  await confirm("恢复默认");
  await page.getByText("默认权限", { exact: true }).waitFor();
  assert.equal(JSON.parse(cli("permissions", "--json")).configured, false);
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await click("锁定");
  await page.getByText("解锁保险箱").waitFor();
  assert.equal(isLocked(), true);
  assert.throws(() => cli("list", "--json"));
  console.log("Dashboard and CLI integration passed");
} finally {
  await browser?.close();
  if (service && service.exitCode == null) {
    const done = once(service, "exit");
    service.kill();
    await done;
  }
  rmSync(dir, { recursive: true, force: true, maxRetries: 4 });
}
