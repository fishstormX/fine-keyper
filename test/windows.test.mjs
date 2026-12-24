import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { asset, shell, win } from "../dist/common.js";
import { dialogOptions } from "../dist/desktop.js";
import { windowsDesktop, windowsDialogArgs } from "../dist/windows.js";

test("Windows desktop checks reject services, Core and inaccessible desktops and release each handle", () => {
  let session = 0,
    edition = "Client",
    handle = null;
  const closed = [];
  const bind = () => ({
    session: (_, id) => id.writeUInt32LE(session),
    open: () => handle,
    close: (h) => closed.push(h),
  });
  const check = () =>
    windowsDesktop(bind, () => "    InstallationType    REG_SZ    " + edition);
  assert.equal(check(), "session_zero");
  session = 2;
  assert.equal(check(), "no_input_desktop");
  handle = 12;
  edition = "Server Core";
  assert.equal(check(), "no_desktop_edition");
  edition = "Server";
  assert.equal(check(), "ready");
  edition = "Client";
  assert.equal(check(), "ready");
  assert.deepEqual(closed, [12, 12]);
  handle = null;
  assert.equal(check(), "no_input_desktop");
  assert.equal(
    windowsDesktop(bind, () => ""),
    "installation_check_failed",
  );
  assert.equal(
    windowsDesktop(() => {
      throw Error();
    }),
    "desktop_check_failed",
  );
});

test("password and approval dialogs launch without hiding the WinForms window", () => {
  const options = dialogOptions(Date.now() + 15000);
  assert.equal(options.windowsHide, false);
  assert.deepEqual(options.stdio, ["pipe", "pipe", "ignore"]);
});

test("Windows PowerShell receives only the fixed script on its command line", () => {
  const args = windowsDialogArgs();
  assert.ok(args.includes("-STA"));
  assert.equal(args.at(-2), "-EncodedCommand");
  assert.equal(
    Buffer.from(args.at(-1), "base64").toString("utf16le"),
    asset("native/dialog.ps1"),
  );
  assert.ok(args.join(" ").length < 32000);
});

test(
  "Windows builds secure input and HTTPS review controls without a visible window",
  { skip: !win },
  () => {
    assert.ok(
      [
        "ready",
        "session_zero",
        "no_input_desktop",
        "no_desktop_edition",
      ].includes(windowsDesktop()),
    );
    const labels = {
      Details: "查看详情",
      Later: "稍后",
      Reject: "拒绝",
      Approve: "批准",
      Value: "值",
      Confirm: "确认",
      OK: "确定",
      Cancel: "取消",
    };
    for (const form of [
      { prompt: "初始化", confirm: true },
      { prompt: "密码" },
      {
        title: "请求",
        summary: 'GET "https://example.org"\n角色',
        review: "详情\n$(throw 'unexpected')",
      },
    ]) {
      const result = spawnSync(shell, windowsDialogArgs(), {
        input: JSON.stringify({ probe: true, labels, ...form }),
        encoding: "utf8",
        ...dialogOptions(Date.now() + 15000),
        stdio: "pipe",
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, "ready");
    }
  },
);
