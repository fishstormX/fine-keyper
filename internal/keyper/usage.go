package keyper

import (
	"strings"

	"github.com/fishstormX/fine-keyper/i18n"
)

func usageText() string {
	return `Fine Keyper • ` + i18n.T("Local credentials and approved actions") + `
  keyper init [--manual] [--prompt]            ` + i18n.T("Create a vault (--manual skips the OS keyring)") + `
  keyper ui | unlock [--socket PATH] | lock         ` + i18n.T("Local dashboard / foreground unlock / lock") + `
  keyper ui [start] [--port N] [--no-open] [--socket PATH]
  keyper ui status | stop   ` + i18n.T("Start in background / show URL / stop dashboard") + `
  keyper doctor | version           ` + i18n.T("Inspect environment") + `
  keyper add NAME [--mode managed|manual] [--fields token,username]
                  [--group default] [--tags work,api] [--description TEXT]
  keyper update NAME [...]          ` + i18n.T("Replace all fields and revoke approvals") + `
  keyper list | delete NAME | enable NAME | disable NAME
  keyper group list | group create NAME
  keyper provider list | provider show NAME
  keyper action list | show NAME | export NAME | delete NAME | disable NAME
  keyper action create NAME [--template github] [--credential NAME]
  keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]
  keyper action request FILE [--script FILE.py]   ` + i18n.T("Submit without a password") + `
  keyper policy add NAME --credential NAME --host HOST --method METHOD
                  [--path /exact] [--field token] [--header Authorization]
  keyper policy list | disable NAME
  keyper action edit NAME | approve NAME [--allow-plaintext] | test NAME
  keyper run NAME [--input field=value ...]
  keyper access apply FILE.yaml | show | reset
  keyper role setup [--no-open] --json   ` + i18n.T("Open the local role form and return a ticket.") + `
  keyper --role ROLE credential setup NAME [--fields token,username] [--no-open] --json
                                  ` + i18n.T("Open a managed credential form. Only the owner enters values.") + `
  keyper role request [--no-open] [--role NAME] [--socket PATH] [--wait]  ` + i18n.T("Request a new role. Only the owner can name and approve it.") + `
  keyper roles [--socket PATH]     ` + i18n.T("List available named roles and effective permissions") + `
  keyper permissions [OP] [--role NAME] [--socket PATH]
  keyper approve ID [--role NAME] [--socket PATH]  ` + i18n.T("Request desktop review or show the owner’s terminal command. Never runs the action.") + `
  keyper approvals list | show ID | approve ID [--allow-plaintext] | reject ID
  keyper approvals status ID [--wait --timeout SECONDS]
  keyper approvals watch [--popup]  ` + i18n.T("Optional recovery only") + `
  keyper audit list [--owner]
  keyper skill install|status|uninstall [--all | --agent NAME]
` + strings.Join([]string{
		i18n.T("Permissions: deny, ask (password), ask_no_password (confirmation only), allow."),
		i18n.T("Manual credentials can only be revealed in the dashboard."),
		i18n.T("Use --owner with the vault password for local management. Delegated reviewers use approvals list --reviewer."),
		i18n.T("The dashboard opens at http://127.0.0.1:17861 by default. Use --no-open to skip the browser."),
		i18n.T("Manage users and roles in keyper ui → Settings → Access & approvals."),
		i18n.T("Select a role with --role NAME and an OS-authenticated service with --socket PATH."),
		i18n.T("Use --wait [--timeout SECONDS] to wait for approval. Resume a run with --ticket ID."),
		i18n.T("Eligible HTTPS requests prompt immediately on the owner desktop. No watcher required."),
		i18n.T("init --prompt requires a secure window and never reads terminal input."),
		i18n.T("macOS/Windows use native secure input. --terminal, SSH and headless sessions skip dialogs."),
		i18n.T("--json only formats output. Use --json --terminal for JSON without native dialogs."),
		i18n.T("Code approval needs a terminal and exact name."),
		i18n.T("approvals watch follows changes in a terminal. watch --popup reviews pending HTTPS tickets once."),
		i18n.T("import --approve validates and confirms once. action test sends nothing. run requires approval."),
		i18n.T("Language follows the system. Override with KEYPER_LANG (en, zh, ja, ko, es, fr)."),
	}, "\n")
}
