# OS users, agent roles and approvals

[简体中文](access.zh-CN.md) · [Example configuration](../examples/access.yaml) · [Security model](../SECURITY.md)

## Give an agent a role

A role is a public label. For example, tell Codex “Use Fine Keyper as `codex` for this task.” The owner assigns the role to an OS account ahead of time. A caller cannot choose an unassigned role. Anyone using that account can select **any** of its assigned roles. Use separate OS accounts to separate mutually untrusted clients.

In a private terminal, inspect the [example](../examples/access.yaml) before applying it. Applying replaces the whole configuration, cancels outstanding tickets and revokes policy-derived grants. It also turns outstanding proposals into ordinary drafts. Existing manual approvals remain subject to the new use permissions. Update all binaries and restart running services first. Older versions cannot open an access-controlled catalog.

```sh
keyper access apply examples/access.yaml
keyper access show
keyper --role codex permissions --json
keyper --role codex permissions key.use --json
```

`self` resolves to the account applying the file. Other names must exist on the host. Names resolve to UID or SID at apply time. Review assignments before reusing OS accounts. With access configured, unknown accounts, missing operations and unassigned roles are denied. Set `require_role: true` to reject calls without a role. Otherwise unqualified calls receive the account's own permissions. Effective access is the more restrictive of the account and role grants. For example, `ask` on the account and `allow` on the role still requires review.

| Operation | CLI | Scope |
| --- | --- | --- |
| `action.add` | `action request FILE` | New action only. Never replaces existing content |
| `action.delete`, `action.disable` | `action delete NAME`, `action disable NAME` | Remove an action or revoke its approval |
| `key.use` | `run NAME` | Run an already approved snapshot |
| `key.add`, `key.update` | `add NAME`, `update NAME` | Managed credentials. Values still require a hidden terminal prompt |
| `key.delete`, `key.disable`, `key.enable` | `delete NAME`, `disable NAME`, `enable NAME` | Managed credentials |
| `key.read` | `permissions key.read` | Always denied to delegated clients. Cannot be granted |

**These grants cover the entire vault.** Assigned callers can inspect credential metadata and action definitions. Use separate vaults for different sets of credentials. Never grant a program broader authority than intended. A user allowed to update credentials can replace their values.

- `deny` blocks the operation. `ask` requires a specific approval. `allow` skips that additional approval.
- Creating a runnable action still requires a trusted destination. With `action.add: allow`, a matching [HTTPS policy](actions.md#requests-and-policies) can approve the action immediately. Other proposals wait for manual review. `ask` forces manual review even when a policy matches. Commands and all Python code always require a human to approve the source. Injected Python also requires explicit plaintext consent.
- `key.use: ask` prompts **per run**, including previously approved actions. `key.use: allow` never bypasses the stored approval, credential state or fingerprint checks.
- The owner can use `keyper audit list --owner`, manage credentials with e.g. `keyper update NAME --owner`, or use `keyper action disable NAME --owner` in a private terminal. This requires the vault password. Roles and socket clients cannot select this path. Owner imports, Manual retrieval, policy changes and access management retain owner authentication. `keyper access reset` restores the original owner workflows. Without an access file, existing policy matching, owner review and approved runs continue to work.
- With access enabled, authenticated requests require the keyring or unlocked service. The anonymous locked inbox cannot establish an OS identity and is disabled. Without access settings it accepts sealed proposals for later manual review.

## Ask and wait

```sh
keyper --role codex action request providers/github.yaml --wait --timeout 300 --json
keyper --role codex run github.example --wait --timeout 300 --json
```

Use only public inputs. Without `--wait`, a request needing review returns `status: pending` and a ticket ID. Waiting defaults to 300 seconds. A timeout returns the pending ticket and does **not** cancel it. Check the status before retrying. A reviewer can reject it. A ticket expires 15 minutes after submission. Up to 256 tickets are retained at once. An expired action proposal may still appear as a draft for owner review.

```sh
keyper --role codex approvals status ID --json
keyper --role codex run github.example --ticket ID --json
```

An approved run resumes automatically while waiting. Otherwise repeat the same command with the same public inputs and `--ticket ID`. Authorization is bound to the OS identity, role, action snapshot, credential revision and inputs. A run consumes its grant once before execution, even if the external operation fails. An approved mutation is applied by the reviewer. Never repeat a deletion or replacement to collect its result.

## Review in another terminal

The vault owner can review from a separate private terminal using the interactive password prompt. Inspect the proposed changes, complete action source and public inputs. Choose one decision per ID.

```sh
keyper approvals list
keyper approvals show ID
keyper approvals approve ID
keyper approvals reject ID
```

`keyper approvals watch --popup` starts an opt-in foreground reviewer. Keep it open. Short HTTP and management requests use native dialogs on macOS, Linux with Zenity, and Windows with PowerShell and Windows Forms. Unavailable dialogs, long requests and code require terminal review. Use `approvals approve ID --allow-plaintext` for injected Python. Commands and injected Python require typing the exact action name. Close the watcher with Ctrl+C. Pending actions can also be approved in the signed-in dashboard. Use the CLI for single-run and credential tickets.

### Delegate to another OS account

An example on a Unix host with a separate account called `builder` and a trusted reviewer called `root` follows. Root receives no implicit Keyper privileges. A host administrator still controls the machine.

```yaml
users:
  builder:
    roles: [codex]
    require_role: true
    permissions: {action.add: ask, key.use: allow, key.delete: deny}
  root:
    reviewer: true
    permissions: {action.add: ask, key.use: ask, key.delete: deny}
roles:
  codex: {action.add: ask, key.use: allow, key.delete: deny}
```

After applying the file, the owner runs `keyper unlock --socket /run/keyper/service.sock`. Use an existing trusted directory writable only by the service owner and traversable by the clients. Keep the vault and session files private. On Windows use a dedicated pipe name such as `team` for `--socket` on both sides. Only connect to the trusted owner's service.

```sh
# builder
keyper --socket /run/keyper/service.sock --role codex permissions --json
# root, in a different terminal
keyper --socket /run/keyper/service.sock approvals list
keyper --socket /run/keyper/service.sock approvals approve ID
```

The service obtains the connecting UID or SID from the local OS. A delegated reviewer must be an explicitly configured account without a selected role and cannot decide its own UID's requests. For a local account configured as reviewer, use `approvals list --reviewer` or `approvals watch --reviewer --popup`. The owner password remains an independent human approval path. Grant reviewer access only to people trusted to authorize code execution as the service account. Never run an agent under a reviewer account.
