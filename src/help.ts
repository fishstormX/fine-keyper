import { t } from "./common.js";
export function help() {
  return (
    `Fine Keyper • ` +
    t("Local credentials and approved actions") +
    `
  keyper init [--manual] [--prompt]            ` +
    t("Create a vault (--manual skips the OS keyring)") +
    `
  keyper ui | unlock [--socket PATH] | lock         ` +
    t("Local dashboard / foreground unlock / lock") +
    `
  keyper ui [start] [--port N] [--no-open] [--socket PATH]
  keyper ui status | stop   ` +
    t("Start in background / show URL / stop dashboard") +
    `
  keyper doctor [--json] | version  ` +
    t("Inspect environment") + " (Windows: windows_dialog)" +
    `
  keyper add NAME [--mode managed|manual] [--fields token,username]
                  [--group default] [--tags work,api] [--description TEXT]
  keyper update NAME [...]          ` +
    t("Replace all fields and revoke approvals") +
    `
  keyper list | delete NAME | enable NAME | disable NAME
  keyper group list | group create NAME
  keyper provider list | provider show NAME
  keyper action list | show NAME | export NAME | delete NAME | disable NAME
  keyper action create NAME [--template github] [--credential NAME]
  keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]
  keyper action request FILE [--script FILE.py]   ` +
    t("Submit without a password") +
    `
  keyper policy add NAME --credential NAME --host HOST --method METHOD
                  [--path /exact] [--field token] [--header Authorization]
  keyper policy list | disable NAME
  keyper action edit NAME | approve NAME [--allow-plaintext] | test NAME
  keyper run NAME [--input field=value ...]
  keyper access apply FILE.yaml | show | reset
  keyper role setup [--no-open] --json   ` +
    t("Open the local role form and return a ticket.") +
    `
  keyper --role ROLE credential setup NAME [--fields token,username] [--no-open] --json
                                  ` +
    t("Open a managed credential form. Only the owner enters values.") +
    `
  keyper role request [--no-open] [--role NAME] [--socket PATH] [--wait]  ` +
    t("Request a new role. Only the owner can name and approve it.") +
    `
  keyper roles [--socket PATH]     ` +
    t("List available named roles and effective permissions") +
    `
  keyper permissions [OP] [--role NAME] [--socket PATH]
  keyper approve ID [--role NAME] [--socket PATH]  ` +
    t(
      "Request desktop review or show the owner’s terminal command. Never runs the action.",
    ) +
    `
  keyper approvals list | show ID | approve ID [--allow-plaintext] | reject ID
  keyper approvals status ID [--wait --timeout SECONDS]
  keyper approvals watch [--popup]  ` +
    t("Optional recovery only") +
    `
  keyper audit list [--owner]
  keyper skill install|status|uninstall [--all | --agent NAME]
` +
    [
      t(
        "Permissions: deny, ask (password), ask_no_password (confirmation only), allow.",
      ),
      t("Manual credentials can only be revealed in the dashboard."),
      t(
        "Use --owner with the vault password for local management. Delegated reviewers use approvals list --reviewer.",
      ),
      t(
        "The dashboard opens at http://127.0.0.1:17861 by default. Use --no-open to skip the browser.",
      ),
      t("Manage users and roles in keyper ui → Settings → Access & approvals."),
      t(
        "Select a role with --role NAME and an OS-authenticated service with --socket PATH.",
      ),
      t(
        "Use --wait [--timeout SECONDS] to wait for approval. Resume a run with --ticket ID.",
      ),
      t(
        "Eligible HTTPS requests prompt immediately on the owner desktop. No watcher required.",
      ),
      t(
        "init --prompt requires a secure window and never reads terminal input.",
      ),
      t(
        "macOS/Windows use native secure input. --terminal, SSH and headless sessions skip dialogs.",
      ),
      t(
        "--json only formats output. Use --json --terminal for JSON without native dialogs.",
      ),
      t("Code approval needs a terminal and exact name."),
      t(
        "approvals watch follows changes in a terminal. watch --popup reviews pending HTTPS tickets once.",
      ),
      t(
        "import --approve validates and confirms once. action test sends nothing. run requires approval.",
      ),
      t(
        "Language follows the system. Override with KEYPER_LANG (en, zh, ja, ko, es, fr).",
      ),
    ].join("\n")
  );
}
