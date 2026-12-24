import { Vault } from "../dist/vault.js";
import { chromium } from "playwright";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { once } from "node:events";
import assert from "node:assert/strict";

const dir = mkdtempSync(join(tmpdir(), "keyper-e2e-"));
const bin = process.execPath;
const cliPath = resolve("dist/cli.js");
const vault = join(dir, "vault");
const env = { ...process.env, KEYPER_HOME: vault };
const pw = "keyper-demo-only-2026";
const fake = "fictional-credential-for-e2e";
const cli = (...args) =>
  execFileSync(bin, [cliPath, ...args], { env, encoding: "utf8" });
let browser, service;
try {
  const fixture = new Vault(vault);
  fixture.init(pw, true);
  fixture.db.close();
  const probe = createServer();
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  const port = String(probe.address().port);
  probe.close();
  const launch = ["--no-open", "--port", port];
  const ui = (op) =>
    JSON.parse(cli("ui", op, ...(op === "start" ? launch : []), "--json"));
  assert.deepEqual(ui("status"), { running: false });
  try {
    const started = ui("start");
    assert.deepEqual(Object.keys(started).sort(), ["pid", "running", "url"]);
    assert.equal(started.running, true);
    assert.equal(started.url, "http://127.0.0.1:" + port);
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
  service = spawn(bin, [cliPath, "ui", ...launch], {
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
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
  const context = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1240, height: 810 },
  });
  const page = await context.newPage();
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
  await page.reload();
  await button("Add credential").first().waitFor();
  const sessionCookie = (await page.context().cookies()).find(
    (c) => c.name === "keyper_" + port,
  );
  assert.ok(sessionCookie?.httpOnly && sessionCookie.sameSite === "Strict");
  assert.ok(Math.abs(sessionCookie.expires - Date.now() / 1000 - 86400) < 60);
  const firstRole = await context.newPage();
  firstRole.setDefaultTimeout(6500);
  await firstRole.goto(address + "/#new-role");
  await firstRole.locator("[name=subject]").waitFor();
  await firstRole.close();
  const sessionClick = async (name) => {
    assert.equal(await dialog.locator("[name=password]").count(), 0);
    await dialog.getByRole("button", { name, exact: true }).click();
  };
  const add = async (name, mode, desc, tags) => {
    await click("Add credential");
    await field("name", name);
    await page.locator("[name=mode]").selectOption(mode);
    await field("description", desc);
    await field("tags", tags);
    await field("value0", fake);
    await sessionClick("Add credential");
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
  await sessionClick("Reveal manual credential");
  await page.getByText(fake, { exact: false }).waitFor();
  await click("Close");
  const tab = async (name) =>
    page
      .locator("nav button")
      .filter({ hasText: new RegExp("^" + name) })
      .click();
  await tab("Templates");
  await page.getByText("GitHub profile").waitFor();
  assert.equal(await page.locator(".template-card").count(), 6);
  const card = page.locator(".template-card").first();
  const cardButton = (name) =>
    card.getByRole("button", { name, exact: true }).click();
  await cardButton("Edit");
  const original = await dialog.locator("textarea").first().inputValue();
  const originalDescription = await dialog
    .locator('[name="description"]')
    .inputValue();
  const repoDescription = "List repositories for the current account.";
  const modified = original
    .replace("/user", "/user/repos")
    .replace(originalDescription, repoDescription);
  await field("source", original.replace("/user", "/user/repos"));
  await field("description", repoDescription);
  await sessionClick("Save template");
  await card
    .getByText("https://api.github.com/user/repos", { exact: true })
    .waitFor();
  await card.getByText(repoDescription, { exact: true }).waitFor();
  await cardButton("Use template");
  assert.equal(await dialog.locator("textarea").first().inputValue(), modified);
  await click("Close");
  await cardButton("Restore original");
  await sessionClick("Restore original");
  await page.getByText("GitHub profile").waitFor();
  await click("New template");
  await field("name", "my-repos");
  await field("source", modified);
  await sessionClick("Save template");
  await card.getByText("my-repos").waitFor();
  await cardButton("Delete");
  await sessionClick("Delete template");
  await card
    .getByText("my-repos", { exact: true })
    .waitFor({ state: "hidden" });
  assert.equal(await page.locator(".template-card").count(), 6);
  await page.locator(".template-card").first().locator("summary").click();
  await page.locator(".template-card pre").first().waitFor();
  await page
    .locator("article")
    .filter({ hasText: "api.github.com" })
    .first()
    .getByRole("button", { name: "Use template" })
    .click();
  await sessionClick("Save action draft");
  await dialog.waitFor({ state: "hidden" });
  await tab("Actions");
  await page.locator(".action-card").getByText(originalDescription).waitFor();
  assert.equal(
    JSON.parse(cli("action", "list", "--json"))["github.example"].description,
    originalDescription,
  );
  await click("Review");
  await sessionClick("Review and approve");
  await dialog.waitFor({ state: "hidden" });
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
  await tab("Actions");
  await click("Review");
  assert.equal(await dialog.locator("pre").textContent(), source);
  await sessionClick("Review and approve");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(
    JSON.parse(cli("action", "list", "--json"))["demo.yaml"].approved,
    true,
  );
  writeFileSync(file, source.replace("demo.yaml", "agent.request"));
  const proposal = JSON.parse(
    cli("action", "request", file, "--json", "--terminal"),
  );
  assert.equal(proposal.status, "pending");
  await tab("Actions");
  await page
    .locator("article")
    .filter({ hasText: "agent.request" })
    .getByRole("timer")
    .waitFor();
  await tab("Pending approvals");
  await click("Refresh");
  const timer = page.locator(".ticket").getByRole("timer");
  assert.match(await timer.innerText(), /^Time left (14:\d\d|15:00)$/);
  await click("Review");
  await dialog.getByRole("timer").waitFor();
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
  const verify = page.getByRole("switch");
  assert.equal(await verify.getAttribute("aria-checked"), "false");
  await verify.click();
  await field("password", "invalid-test-value");
  await click("Turn on password checks");
  await dialog.getByRole("alert").waitFor();
  await confirm("Turn on password checks");
  await page.locator('[role="switch"][aria-checked="true"]').waitFor();
  await tab("Credentials");
  await click("Reveal");
  await confirm("Reveal manual credential");
  await page.getByText(fake, { exact: false }).waitFor();
  await click("Close");
  await tab("Settings");
  await page.getByText("Default access", { exact: true }).waitFor();
  await grant("key.delete", "ask");
  await grant("key.use", "ask_no_password");
  await grant("role.add", "ask");
  assert.equal(
    await page.locator('[data-operation="role.add"] button').count(),
    2,
  );
  await addSubject("Add role", "codex");
  assert.equal(await page.locator(".permission-guide dd").count(), 4);
  const choices = page.locator('[data-operation="key.use"] [data-mode]');
  assert.equal(await choices.count(), 4);
  for (const choice of await choices.all()) {
    assert.ok(await choice.getAttribute("title"));
  }
  assert.equal(await choices.last().isDisabled(), true);
  assert.equal(
    await page
      .locator('[data-operation="key.delete"] [aria-pressed="true"]')
      .getAttribute("data-mode"),
    "ask",
  );
  await grant("action.add", "ask_no_password");
  await grant("key.use", "ask");
  await grant("key.delete", "ask");
  await click("Review changes");
  await dialog.getByText("Apply permissions").waitFor();
  await dialog.locator("li.grant-warning").first().waitFor();
  await field("password", pw);
  await click("Apply permissions");
  assert.equal(JSON.parse(cli("permissions", "--json")).configured, false);
  await dialog.getByRole("checkbox").check();
  await field("password", "invalid-test-value");
  await click("Apply permissions");
  await dialog.getByRole("alert").waitFor();
  assert.equal(JSON.parse(cli("permissions", "--json")).configured, false);
  await confirm("Apply permissions");
  await page.getByText("Access settings saved").waitFor();
  assert.equal(
    JSON.parse(cli("permissions", "--json")).permissions["key.use"],
    "ask_no_password",
  );
  writeFileSync(file, source.replace("demo.yaml", "codex.new"));
  const request = JSON.parse(
    cli("--role", "codex", "action", "request", file, "--json", "--terminal"),
  );
  assert.equal(request.status, "pending");
  const roles = JSON.parse(cli("roles", "--json"));
  assert.deepEqual(Object.keys(roles), ["codex"]);
  assert.equal(roles.codex["action.add"], "ask_no_password");
  const deferred = JSON.parse(
    cli("--role", "codex", "approve", request.ticket, "--terminal", "--json"),
  );
  assert.equal(deferred.status, "pending");
  assert.equal(deferred.ticket, request.ticket);
  const ownerCommand = `keyper approvals approve ${request.ticket} --terminal`;
  assert.equal(deferred.next, "owner_confirmation");
  assert.equal(deferred.ownerCommand, ownerCommand);
  assert.ok(deferred.message);
  const ssh = execFileSync(
    bin,
    [cliPath, "--role", "codex", "approve", request.ticket],
    {
      env: { ...env, SSH_CONNECTION: "test", KEYPER_LANG: "zh" },
      encoding: "utf8",
    },
  );
  assert.match(ssh, /机器主人/);
  assert.equal(ssh.trim().split(/\r?\n/).at(-1), ownerCommand);
  await tab("Pending approvals");
  await page.locator(".ticket").filter({ hasText: "codex.new" }).waitFor();
  await click("Review");
  await sessionClick("Review and approve");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(
    JSON.parse(
      cli("--role", "codex", "approvals", "status", request.ticket, "--json"),
    ).status,
    "approved",
  );
  await tab("Settings");
  await page.getByText("Configured", { exact: true }).waitFor();
  await verify.click();
  await confirm("Turn off password checks");
  await page.locator('[role="switch"][aria-checked="false"]').waitFor();
  const permissions = JSON.parse(
    cli("--role", "codex", "permissions", "--json"),
  ).permissions;
  assert.equal(permissions["key.use"], "ask");
  assert.equal(permissions["key.delete"], "ask");
  assert.equal(permissions["action.add"], "ask_no_password");
  assert.equal(permissions["key.read"], "deny");
  const role = JSON.parse(
    cli("--role", "codex", "role", "request", "--no-open", "--json"),
  );
  assert.equal(role.status, "pending");
  assert.equal(role.reviewUrl, address + "/#role-request=" + role.ticket);
  const reviewPage = await page.context().newPage();
  reviewPage.setDefaultTimeout(6500);
  await reviewPage.goto(role.reviewUrl);
  const roleDialog = reviewPage.getByRole("dialog");
  await roleDialog.getByText(role.ticket, { exact: false }).waitFor();
  await roleDialog.locator("[name=name]").fill("claude");
  const level = roleDialog.locator('[name="key.use"]');
  assert.equal(await level.inputValue(), "ask_no_password");
  assert.equal(await level.locator("[value=allow]").count(), 0);
  await roleDialog.locator(".grant-warning").waitFor();
  await roleDialog.getByRole("checkbox").check();
  await level.selectOption("ask");
  assert.equal(await roleDialog.getByRole("checkbox").isChecked(), false);
  assert.equal(await roleDialog.locator(".grant-warning").count(), 0);
  await roleDialog.locator('[name="role.add"]').selectOption("deny");
  await roleDialog.getByRole("checkbox").check();
  await roleDialog.locator("[name=password]").fill(pw);
  await roleDialog
    .getByRole("button", { name: "Approve and create role" })
    .click();
  await roleDialog
    .getByText("The agent can now retrieve this role name", { exact: false })
    .waitFor();
  await reviewPage.close();
  const outcome = JSON.parse(
    cli("--role", "codex", "approvals", "status", role.ticket, "--json"),
  );
  assert.equal(outcome.createdRole, "claude");
  assert.equal(outcome.status, "approved");
  const child = JSON.parse(
    cli("--role", "claude", "permissions", "--json"),
  ).permissions;
  assert.equal(child["role.add"], "deny");
  assert.equal(child["key.use"], "ask");
  const deletion = JSON.parse(
    cli("--role", "codex", "delete", "cloud-staging", "--terminal", "--json"),
  );
  assert.equal(deletion.status, "pending");
  assert.ok(deletion.ticket);
  await tab("Pending approvals");
  await page.locator(".ticket").filter({ hasText: "cloud-staging" }).waitFor();
  await click("Review");
  await dialog.getByText("Approval applies this change immediately.").waitFor();
  await field("password", "invalid-test-value");
  await click("Review and approve");
  await dialog.getByRole("alert").waitFor();
  assert.equal(
    JSON.parse(
      cli("--role", "codex", "approvals", "status", deletion.ticket, "--json"),
    ).status,
    "pending",
  );
  await click("Close");
  await click("Reject");
  await sessionClick("Reject");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(
    JSON.parse(
      cli("--role", "codex", "approvals", "status", deletion.ticket, "--json"),
    ).status,
    "rejected",
  );
  const retry = JSON.parse(
    cli("--role", "codex", "delete", "cloud-staging", "--terminal", "--json"),
  );
  await click("Refresh");
  await page.getByText(retry.ticket, { exact: false }).waitFor();
  await click("Review");
  await dialog.getByRole("timer").waitFor();
  await page.clock.setFixedTime(new Date(Date.now() + 855000));
  await dialog.locator(".countdown.urgent").waitFor();
  assert.match(await timer.innerText(), /^Time left 00:\d\d$/);
  await page.clock.setFixedTime(new Date(Date.now() + 901000));
  await dialog.getByRole("timer").waitFor({ state: "hidden" });
  assert.equal(
    await dialog.getByRole("button", { name: "Review and approve" }).count(),
    0,
  );
  await click("Close");
  await page.getByRole("button", { name: "Expired · 1" }).click();
  await page.locator(".ticket").filter({ hasText: retry.ticket }).waitFor();
  assert.equal(await page.locator(".ticket button").count(), 0);
  await page.clock.setFixedTime(new Date());
  await tab("Credentials");
  await tab("Settings");
  await page.getByText("Configured", { exact: true }).waitFor();
  await page.locator(".subject").filter({ hasText: "codex" }).click();
  assert.equal(
    await page
      .locator('[data-operation="key.add"] [data-mode="ask"]')
      .isDisabled(),
    true,
  );
  await grant("key.delete", "deny");
  await grant("key.delete", "ask");
  assert.equal(await button("Review changes").isDisabled(), true);
  assert.equal(
    await page
      .locator("[data-operation='key.use'] [aria-pressed=true]")
      .getAttribute("data-mode"),
    "ask",
  );
  await page.locator(".subject").filter({ hasText: "Default role" }).click();
  await grant("key.use", "deny");
  await grant("key.use", "allow");
  await page.locator(".subject").filter({ hasText: "codex" }).click();
  assert.equal(
    await page
      .locator("[data-operation='key.use'] [aria-pressed=true]")
      .getAttribute("data-mode"),
    "deny",
  );
  await click("Discard changes");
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
  await dialog.getByRole("checkbox").check();
  await sessionClick("恢复默认");
  await page.getByText("默认权限", { exact: true }).waitFor();
  assert.equal(JSON.parse(cli("permissions", "--json")).configured, false);
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await click("锁定");
  await page.getByText("解锁保险箱").waitFor();
  await page.reload();
  await page.getByText("解锁保险箱").waitFor();
  assert.equal(isLocked(), true);
  assert.throws(() => cli("list", "--json"));
  // No configured roles and the vault is locked. The dashboard must keep
  // the exact ticket across login, review, and the final CLI status read.
  const setup = JSON.parse(cli("role", "setup", "--no-open", "--json"));
  assert.equal(setup.status, "pending");
  assert.equal(setup.reviewUrl, address + "/#new-role=" + setup.ticket);
  const setupStatus = () =>
    JSON.parse(cli("approvals", "status", setup.ticket, "--json"));
  assert.equal(setupStatus().status, "pending");
  const waiting = spawn(
    bin,
    [
      cliPath,
      "approvals",
      "status",
      setup.ticket,
      "--json",
      "--wait",
      "--timeout",
      "60",
    ],
    { env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let feedback = "";
  waiting.stdout.on("data", (data) => {
    feedback += data;
  });
  const completed = once(waiting, "close");
  await page.goto(setup.reviewUrl);
  await page.locator(".language-picker select").selectOption("en");
  await field("password", pw);
  await click("Unlock");
  await dialog.getByText(setup.ticket, { exact: false }).waitFor();
  await field("name", "local-agent");
  await dialog.locator('[name="key.use"]').selectOption("ask");
  await dialog.getByRole("checkbox").check();
  await confirm("Approve and create role");
  await dialog
    .getByText("The agent can now retrieve this role name", { exact: false })
    .waitFor();
  assert.equal(setupStatus().status, "approved");
  assert.equal(setupStatus().createdRole, "local-agent");
  assert.equal((await completed)[0], 0);
  assert.equal(JSON.parse(feedback).createdRole, "local-agent");
  assert.equal(JSON.parse(feedback).id, setup.ticket);
  assert.equal(
    JSON.parse(cli("--role", "local-agent", "permissions", "--json"))
      .permissions["key.use"],
    "ask",
  );
  const agent = (...args) => cli("--role", "local-agent", ...args, "--json");
  const entry = JSON.parse(
    agent(
      "credential",
      "setup",
      "provider-demo",
      "--fields",
      "token,account",
      "--no-open",
    ),
  );
  assert.equal(entry.reviewUrl, address + "/#new-credential=" + entry.ticket);
  assert.equal(entry.status, "pending");
  assert.ok(!entry.opened);
  const receipt = () => JSON.parse(agent("approvals", "status", entry.ticket));
  assert.equal(receipt().mode, "ask");
  await page.goto(entry.reviewUrl);
  await dialog.getByText(entry.ticket, { exact: false }).waitFor();
  assert.equal(
    await dialog.locator("[name=secret0]").getAttribute("type"),
    "password",
  );
  await field("secret0", fake);
  await field("secret1", "demo");
  await confirm("Save managed credential");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(receipt().status, "approved");
  assert.equal(receipt().name, "provider-demo");
  const catalog = agent("list");
  assert.ok(
    JSON.parse(catalog).some(
      (c) => c.name === "provider-demo" && c.mode === "managed",
    ),
  );
  assert.ok(!(catalog + JSON.stringify(receipt())).includes(fake));
  console.log("Dashboard and CLI integration passed");
} finally {
  await browser?.close();
  if (service && service.exitCode == null) {
    const done = once(service, "exit");
    try {
      cli("ui", "stop", "--json");
    } catch {
      service.kill();
    }
    await done;
  }
  rmSync(dir, { recursive: true, force: true, maxRetries: 4 });
}
