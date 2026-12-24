import { createRequire } from "node:module";
import { join } from "node:path";
import { asset, command, systemDir } from "./common.js";

// Keep desktop discovery independent of PowerShell, including browser setup.
// Cache the bindings only. The active desktop can change between requests.
function bindDesktop() {
  const ffi = createRequire(import.meta.url)("koffi") as typeof import("koffi");
  const kernel = ffi.load(join(systemDir, "kernel32.dll"));
  const user = ffi.load(join(systemDir, "user32.dll"));
  return {
    session: kernel.func(
      "int __stdcall ProcessIdToSessionId(uint32_t, void *)",
    ),
    open: user.func(
      "void * __stdcall OpenInputDesktop(uint32_t, int, uint32_t)",
    ),
    close: user.func("int __stdcall CloseDesktop(void *)"),
  };
}
let bindings: ReturnType<typeof bindDesktop> | undefined;
export function windowsDesktop(
  bind = () => (bindings ??= bindDesktop()),
  query = command,
) {
  try {
    const api = bind();
    const id = Buffer.alloc(4);
    if (!api.session(process.pid, id)) return "session_check_failed";
    if (!id.readUInt32LE()) return "session_zero";
    const type = query(join(systemDir, "reg.exe"), [
      "query",
      String.raw`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
      "/v",
      "InstallationType",
    ])
      .match(/InstallationType\s+REG_SZ\s+([^\r\n]+)/i)?.[1]
      .trim();
    if (!type) return "installation_check_failed";
    if (!/^(Client|Server)$/i.test(type)) return "no_desktop_edition";
    // DESKTOP_READOBJECTS | DESKTOP_SWITCHDESKTOP, as in the native client.
    const handle = api.open(0, 0, 0x101);
    if (!handle) return "no_input_desktop";
    api.close(handle);
    return "ready";
  } catch {
    return "desktop_check_failed";
  }
}

// Only the bundled script is command text. All request data travels over stdin.
export function windowsDialogArgs() {
  return [
    "-NoProfile",
    "-NonInteractive",
    "-STA",
    "-EncodedCommand",
    Buffer.from(asset("native/dialog.ps1"), "utf16le").toString("base64"),
  ];
}
