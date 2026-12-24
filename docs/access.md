# Local roles and approvals

[简体中文](access.zh-CN.md) · [Example configuration](../examples/access.yaml) · [Security model](../SECURITY.md)

## Give an agent a role

The agent launches the relevant setup window. You choose role names, enter credentials and confirm grants. Existing access settings remain under your control. The agent must check the selected role and its permissions before acting.

**Choose a named role first.** Follow the user's assignment. Otherwise run `keyper roles --json` to see the named roles and effective permissions available to this OS account. Use a clear match for the agent and task. If several fit, ask the user to choose. If unassigned and none fits, launch the ticketed role form. **The default role requires explicit user consent for this task.** A missing role, empty list, error or denial never grants consent.

A role is a public label. Tell Codex “Use Fine Keyper as `codex` for this task.” Each permission is limited by the same operation on the default role. With no `--role` it checks **Default role**. Unknown names and missing grants are denied. Any process using the same local account can select any role. Use separate OS accounts and vaults to isolate mutually untrusted clients.

## Configure permissions in the dashboard

The dashboard and CLI use the same configuration. Update all binaries and restart running services first.

1. Sign in to `keyper ui`. Under **Settings → Access & approvals**, choose **Default role** to configure calls without a role.
2. Set the permission for each operation. To require approval on every run, set **Use a key** to **Ask for approval** or **Passwordless approval**. This is separate from approving an action version.
3. Click **+** to add `codex`. New roles copy the default grants. Reduce them as needed. Lowering a default reduces any higher grants. Raising a default never restores them automatically.
4. Click **Review changes**, check the affected tickets and save. With **Verify each dashboard change** enabled, enter the vault password. This switch defaults to off and always requires the password to change. It covers dashboard changes, runs and Manual reveals. Either explicit role approval mode takes precedence when granting a ticket. CLI authentication is separate. Owner-mode `keyper add` asks for the vault password and then each credential field value. `keyper action create` and `keyper action import` still require the vault password.

Applying changes or using **Restore defaults** replaces the whole configuration, cancels outstanding tickets, turns outstanding proposals into drafts and revokes policy approvals. Manual approvals remain subject to the new use permissions. Restoring defaults removes all assignments.

The permission order is `deny < ask < ask_no_password < allow`. The dashboard highlights each increase and requires explicit confirmation before saving, including when restoring defaults expands access. Older named roles above the ceiling are capped on read. YAML with excessive grants is rejected. Browser sign-in lasts up to 24 hours across tabs and reloads. Locking, a new login or restarting the service invalidates it.

## Let an agent request a role

1. In Settings, enable **Request a new role** for both the default and requesting role. Only `deny` (also the omitted value) and `ask` are valid. The legacy `users` format cannot delegate role creation.
2. The agent runs `keyper --role codex role request --json` once. Keep the ticket and give the owner its `reviewUrl`. If necessary, a local keyring-backed request starts the dashboard and opens the exact form. A local link must be opened on the machine running the service.
3. The owner opens the link or selects the ticket under **Pending approvals**. Check the requester and ticket. Choose a unique name, review or reduce each default permission, check the confirmation box and enter the vault password. A new role can exceed the requester's own grants up to the default ceiling. The link carries no authorization. A private terminal also supports `keyper approvals approve ID --terminal` with the full default grants.
4. The agent runs `keyper --role codex approvals status ID --json` with the original identity. After approval, `createdRole` contains the name. Check effective permissions before using it. The ticket lasts 15 minutes. Use `--wait` only if the owner already has access to the queue.

### First role on this machine

An unassigned local agent runs `keyper role setup --json` once, without a role or socket. The dashboard starts if needed and opens the exact form. Send the returned `reviewUrl` and `ticket` to the owner, then wait with `keyper approvals status ID --wait --timeout 300 --json`. The owner opens that exact link, signs in, verifies the ticket ID, names the role and approves the grants with a fresh password. On `approved` use `createdRole`. On timeout, query the same ID again. A rejection or expiry ends the flow.

The link expires in 15 minutes. Before it is opened, the ID is kept only by the running dashboard and a restart invalidates it. Once opened after login, the encrypted approval queue tracks the same ticket. Initial approval enables access rules. If you keep **Add a key** at **Ask for approval**, both the default and first role can request additions with your password. Choose **Deny** to keep this off. Existing defaults are never raised by setup. This invalidates other pending operations and policy approvals. An explicit `default.role.add: deny` or legacy `users` configuration blocks setup. An omitted grant permits an owner setup link only. Delegated creation still requires `ask`. Setup grants no default-role business access.

### Vault and credential prompts

The agent checks `keyper doctor --json` first. For an empty local vault, `keyper init --prompt --json` waits for a secure system window and never reads terminal input. Cancellation ends the attempt. If no secure desktop is available, the owner runs `keyper init` in a private terminal.

After checking existing actions and credentials, the agent runs `keyper --role codex credential setup openrouter --fields token --json`, then `keyper --role codex approvals status ID --wait --timeout 300 --json`. Substitute the actual role, public credential name and up to 16 distinct field names. The default field is `token`. Only a signed-in owner can fill and save this Managed credential. `key.add: deny` blocks the request. `ask` requires a fresh password. Even `allow` requires the owner to enter the value. Saving checks the ticket and cannot overwrite a credential. The ticket contains no value.

Role and credential forms open in the local dashboard. The CLI returns a ticket and, when available, a `reviewUrl`. `opened: true` means the desktop launcher started. SSH, headless sessions, `--terminal`, `--no-open` and remote socket calls skip browser launch. Open the link on the service machine if needed. Closing the form leaves the ticket pending for the remainder of its 15 minutes. Check the same ID, never submit duplicates.

## Configure permissions from the CLI

Inspect the [example](../examples/access.yaml) before applying it in a private terminal. If you used the dashboard, skip `access apply` to keep your settings.

```sh
keyper access apply examples/access.yaml
keyper access show
keyper --role codex permissions --json
keyper --role codex permissions key.use --json
```

The [example](../examples/access.yaml) uses a top-level `default` map and a `roles` map. The service binds local access to the OS identity applying the configuration. No role can grant `key.read` or reviewer privileges.

**Existing installations.** Older `users` configurations retain their original account ceilings and reviewer assignments until replaced. The dashboard previews the local account as default and caps the converted roles accordingly. With `require_role` the suggested default denies every operation. Saving that preview converts the configuration and removes other accounts and reviewers. Keep the `users` format for cross-account access. Do not combine `users` with `default`.

| Operation | CLI | Scope |
| --- | --- | --- |
| `role.add` | `role request` | Request a role for owner approval |
| `action.add` | `action request FILE` | New action only. Never replaces existing content |
| `action.delete`, `action.disable` | `action delete NAME`, `action disable NAME` | Remove an action or revoke its approval |
| `key.use` | `run NAME` | Run an already approved snapshot |
| `key.add`, `key.update` | `add NAME`, `update NAME` | Managed credentials. A person enters values at a masked prompt |
| `key.delete`, `key.disable`, `key.enable` | `delete NAME`, `disable NAME`, `enable NAME` | Managed credentials |
| `key.read` | `permissions key.read` | Always denied to delegated clients. Cannot be granted |

**These grants cover the entire vault.** Assigned callers can inspect credential metadata and action definitions. Use separate vaults for different sets of credentials. Never grant a program broader authority than intended. A user allowed to update credentials can replace their values.

| Permission | Value | Effect |
| --- | --- | --- |
| Deny | `deny` | The role cannot request this operation. |
| Ask for approval | `ask` | The owner enters the vault password to approve each request once. |
| Passwordless approval | `ask_no_password` | A human confirms each request once without re-entering the password. |
| No extra approval | `allow` | Proceed directly subject to action and credential checks. |

Existing `ask` grants now require a password per approval. Choose **Passwordless approval** to keep one-click confirmation. Initial sign-in, unlocking the vault and entering new credential values are separate steps.

- Creating a runnable action still requires a trusted destination. With `action.add: allow`, a matching [HTTPS policy](actions.md#requests-and-policies) can approve the action immediately. Other proposals wait for manual review. Either approval mode forces manual review even when a policy matches. Commands and all Python code always require a human to approve the source. Injected Python also requires explicit plaintext consent.
- Approving `action.add` authorizes that action version. Either approval mode on `key.use` prompts **per run**, including previously approved actions. `key.use: allow` never bypasses the stored approval, credential state or fingerprint checks.
- The owner can use `keyper audit list --owner`, manage credentials with e.g. `keyper update NAME --owner`, or use `keyper action disable NAME --owner` in a private terminal. This requires the vault password. Roles and socket clients cannot select this path. Only the signed-in dashboard can reveal Manual credentials. Owner imports, policy changes and access management retain owner authentication. `keyper access reset` restores the original owner workflows. Without an access file, existing policy matching, owner review and approved runs continue to work.
- With access enabled, authenticated requests require the keyring or unlocked service. The anonymous locked inbox cannot establish an OS identity and is disabled. Without access settings it accepts sealed proposals for later manual review.

## Ask and wait

```sh
keyper --role codex action request providers/github.yaml --wait --timeout 300
keyper --role codex run github.example --wait --timeout 300
```

A new request first saves a pending ticket. If the vault can review it, a built-in HTTPS proposal requiring manual review opens a native dialog immediately on the owner's desktop. The same applies to each HTTPS run requiring review. This works directly with an available OS keyring or through the existing unlocked service. No watcher is needed. For a service call, the owner decides on the service desktop. A socket caller cannot send an approval through the prompt. With access configured, only `ask` and `ask_no_password` automatically open this dialog on submission. A proposal under `allow` still needs a matching policy or separate manual approval.

The approval button distinguishes **Allow future calls** from **Allow once**. Check the requesting role, action, credential, description and HTTPS request. The method (GET by default) and origin are fixed by the action. A proposal shows the path template. A single run shows the path with public inputs substituted and escaped. The preview omits query parameters and headers. Open **Details** to check the exact path, public inputs, fingerprint, ticket ID and full source before approving. Expanding or collapsing details keeps the same ticket and timeout. Linux with Zenity switches views within that timeout. Never put secrets in inputs or source. After approval, `ask` opens a separate secure password prompt. Cancelling keeps the ticket pending. `ask_no_password` skips this step.

- **Approve** records a manual approval. An action request returns `approved`. A run continues immediately and spends its ticket once. A changed action or credential invalidates the review. The CLI also checks the submitted file and any separate script again before accepting a native approval.
- **Reject** fails the command and records `rejected`.
- **Later**, closing the window and timeout return `pending` with the ticket ID. The window waits up to two minutes, bounded by the requested timeout and ticket expiry. A decision ends the wait.

The requesting role appears as `account.role`, for example `hyxia.codex`. This display label does not change permissions. Expand **Details** to check the two names separately and verify the authenticated user ID (UID on macOS and Linux, SID on Windows). If the name is unavailable, check the ID before deciding. A role is a public label.

Without a dialog, `action request` and `run` return a pending ticket immediately unless given `--wait` (300 seconds by default). A timeout leaves the ticket pending. Tickets expire after 15 minutes. The dashboard counts down in the queue and review dialog, highlights the final minute and removes decision buttons at expiry. The **Expired** tab retains the most recent 128 expired tickets separately from the 256 live slots. Expiry also invalidates an unused single-run grant. The original caller can query `approvals status ID` for `expired`. Submit again for a new ticket. A sealed anonymous submission while locked has no authenticated ticket and becomes an owner draft after unlock.

### Language

Native dialogs use the language of the process showing them. With a service, this is the owner's service, including for requests from a different account. Set `KEYPER_LANG` before starting the service to override its system language. Supported values are `en`, `zh`, `ja`, `ko`, `es` and `fr`. Regional variants use their base language. English is the fallback. The dashboard remembers a manual choice in each browser. Its **System language** option follows browser preferences.

### Desktop and terminal input

On macOS and Windows, `keyper init` opens one secure window with two password fields. Management commands use a separate masked window for each required secret. Enter submits. Esc or Cancel aborts the command. Linux with Zenity supports two masked initialization prompts and HTTPS approval. Other Linux CLI input uses a private terminal.

Use `--terminal` to skip windows. SSH, headless sessions, Windows services and Server Core also skip them. If native input is unavailable, Keyper requires a hidden interactive terminal prompt and refuses piped passwords. A service started with `--terminal` stays in terminal mode. `--json` only changes output formatting. Secure input and approval dialogs work the same way even when stdout is redirected. Use `--json --terminal` to receive structured output without windows. Commands that require a password still need an interactive terminal in this mode.

<a id="windows-dialogs"></a>

**Windows dialog diagnostics** — Run `keyper doctor --json` in the same session. The `windows_dialog` field reports on the local CLI. If a service handles approvals, check its session and startup flags separately.

- `ready` means the desktop is accessible and PowerShell built the masked form without showing it. Approval still depends on the request type and permissions.
- `ssh`, `terminal`, `session_zero`, `no_desktop_edition` or `no_input_desktop` mean the session skips dialogs. Use a signed-in, unlocked desktop without `--terminal`.
- `powershell_missing` or `dialog_helper_failed` means Windows PowerShell or the WinForms helper was unavailable. Check local application restrictions.
- `session_check_failed`, `installation_check_failed` or `desktop_check_failed` means Keyper could not verify the session, Windows edition or native desktop APIs.

```sh
keyper --role codex approvals status ID --json
keyper --role codex run github.example --ticket ID --json
```

An approved run resumes automatically while waiting. Otherwise repeat the same command with the same public inputs and `--ticket ID`. Authorization is bound to the OS identity, role, action snapshot, credential revision and inputs. A run consumes its grant once before execution, even if the external operation fails. An approved mutation is applied by the reviewer. Never repeat a deletion or replacement to collect its result.

### Reopening a dialog and reviewing on headless Linux

Using the original account and role, an agent can run `keyper --role codex approve ID --json` to reopen a pending built-in HTTPS review. The owner sees the same approval, rejection and deferral options. This command waits only for the dialog. It does not accept `--wait`, execute the action, consume a grant or extend the ticket lifetime. Respect **Later** unless the user asks to reopen the prompt.

The agent follows the same submission flow on every platform and runs `keyper --role codex approve ID --json` under the original role. Linux dialogs require `DISPLAY` or `WAYLAND_DISPLAY` and `/usr/bin/zenity`. With no window, SSH, `--terminal` or an unavailable dialog helper, the CLI immediately asks for separate confirmation by the machine owner. Plain output shows the instructions and command. JSON includes these fields.

| Field | Built-in HTTPS example |
| --- | --- |
| `status` | `pending` |
| `next` | `owner_confirmation` |
| `ticket` | `a1b2c3d4e5f60718293a4b5c` |
| `message` | Localized instructions for owner confirmation |
| `ownerCommand` | `keyper approvals approve a1b2c3d4e5f60718293a4b5c --terminal` |

The agent passes the command to the machine owner. The owner runs `approvals approve` in a private terminal for the same vault, authenticates and reviews the request. The command omits the agent role and uses `--terminal` to keep confirmation in the terminal. For Python requests with plaintext injection, `next` is `owner_plaintext_confirmation` and the command includes `--allow-plaintext`. Review the source first and proceed only if the script should receive plaintext. Choosing **Later**, closing the dialog or letting it time out does not trigger terminal instructions.

## Review in another terminal

Review changes, full source and public inputs in a private terminal. Each `ask` approval requires the owner password. For `ask_no_password`, eligible HTTPS tickets can use the owner desktop with an unlocked OS keyring. A terminal alone cannot establish ownership. Sign in to `approvals watch` once to confirm multiple tickets without repeating the password. Standalone terminal commands authenticate a new owner session.

```sh
keyper approvals list
keyper approvals show ID
keyper approvals approve ID
keyper approvals reject ID
```

Use `keyper approvals watch` for optional foreground terminal review. It follows local database changes or checks the service revision for socket clients. Ctrl+C stops it. To revisit skipped tickets, the owner can run `keyper approvals watch --popup` once. It tries eligible HTTPS tickets, skips open dialogs and exits. Delegated reviewers use explicit terminal commands only.

**Pending approvals** shows live tickets and expiration times. The owner can approve built-in HTTPS proposals, single HTTPS runs and management changes, or reject a ticket. A mutation takes effect immediately. Python and command approvals require the exact action name in a terminal. For Python with `inject`, use `keyper approvals approve ID --allow-plaintext`. Review saved drafts in **Actions**.

### Delegate to another OS account

An example on a Unix host with a separate account called `builder` and a trusted reviewer called `root` follows. Root receives no implicit Keyper privileges. A host administrator still controls the machine. Delegated reviewers cannot grant `ask` tickets, which require the owner password.
```yaml
users:
  builder:
    roles: [codex]
    require_role: true
    permissions: {action.add: ask_no_password, key.use: allow, key.delete: deny}
  root:
    reviewer: true
    permissions: {action.add: ask_no_password, key.use: ask_no_password, key.delete: deny}
roles:
  codex: {action.add: ask_no_password, key.use: allow, key.delete: deny}
```

After applying the file, the owner runs `keyper unlock --socket /run/keyper/service.sock`. Use an existing trusted directory writable only by the service owner and traversable by the clients. Keep the vault and session files private. On Windows use a dedicated pipe name such as `team` for `--socket` on both sides. Only connect to the trusted owner's service.

```sh
# builder
keyper --socket /run/keyper/service.sock --role codex permissions --json
# root, in a different terminal
keyper --socket /run/keyper/service.sock approvals list
keyper --socket /run/keyper/service.sock approvals approve ID
```

The service obtains the connecting UID or SID from the local OS. A delegated reviewer must be an explicitly configured account without a selected role and cannot decide its own UID's requests. For a local account configured as reviewer, use `approvals list --reviewer` or `approvals watch --reviewer`. The owner password remains an independent human approval path. Grant reviewer access only to people trusted to authorize code execution as the service account. Never run an agent under a reviewer account.
