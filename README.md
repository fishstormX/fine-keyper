<p align="center">
  <img src="native/pip.svg" width="172" height="172" alt="Pip, the Fine Keyper owl, guarding a golden key">
</p>

<h1 align="center">Fine Keyper</h1>

<p align="center">
  <a href="https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-5162cc"></a>
  <img alt="Node.js 22.13+" src="https://img.shields.io/badge/Node.js-22.13%2B-43853d">
  <img alt="macOS / Windows / Linux" src="https://img.shields.io/badge/macOS_·_Windows_·_Linux-252a3a">
  <a href="skills/fine-keyper/SKILL.md"><img alt="Agent Skills" src="https://img.shields.io/badge/Agent_Skills-fine--keyper-6451ce"></a>
</p>

<p align="center"><strong>Give agents access to actions. Keep keys out of chat.</strong></p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a><br>
  <a href="docs/actions.md">Action cookbook</a> · <a href="docs/agents.md">Agent guide</a> · <a href="SECURITY.md">Security model</a>
</p>

Fine Keyper is a local vault for developers, scripts and AI agents. You define and approve an action, such as looking up the current GitHub account. The agent calls it by name and gets just the login and ID.

> [!IMPORTANT]
> **Keep plaintext credentials out of model conversations.** With Managed actions, Keyper sends the request or signs it locally. Compared with giving an agent a secret in its environment or a configuration file it can decrypt, this removes the need for the agent to read or forward the secret. That reduces exposure through prompts, chat history and model providers.
>
> **Output filtering is a best-effort safeguard.** Keyper withholds action results when it detects a plaintext secret or a common encoding such as Base64 or hex. A malicious script with access to plaintext can still transform the secret to evade detection or send it over the network. Review scripts before granting plaintext access.
>
> **Protect the host running Keyper.** Someone with sufficient access to the machine may still recover keys from process memory or the OS keyring. Authenticated services and explicitly authorized programs may receive plaintext. Approve only trusted scripts, programs and destinations, and limit the fields they return. See the [security model](SECURITY.md).

```console
$ keyper run github.example --json
{"id":12345,"login":"octocat"}
```

## Features

- **Two ways to store a credential.** Choose Manual for retrieval, or choose Managed for action-only access. Group multiple named fields, add tags and rotate a set together.
- **Review before running.** The approved YAML fixes the destination, method and authentication. Editing an action or replacing its credential revokes approval.
- **Six starting templates.** GitHub, GitLab, OpenAI, HMAC, Python and a trusted command. Render headers, query parameters, form fields or JSON. Pass non-secret parameters at runtime.
- **A local dashboard.** Search credentials, inspect an action, manage approvals and review activity. Choose light or dark mode and one of six languages. No account or hosted service.
- **One portable Skill.** Install the same instructions for eight agent clients. The CLI also works on its own.
- **Unattended operation.** The local OS keyring can unlock the managed compartment. A password works when a keyring is unavailable.

## Quick start

Use **Node.js 22.13 or newer and npm**. The package includes the dashboard, native dialog resources and Agent Skill. Only Python actions require Python 3.

### 1. Install with npm

Download and unzip the `fine-keyper-npm` artifact from a successful GitHub Actions run. Run these commands in the folder containing the tarball on macOS, Linux or Windows.

```sh
npm install -g ./fine-keyper-0.2.0-dev.tgz
keyper version
```

To build from a source archive, run `npm ci` and `npm pack` at the repository root, then use the same installation command. Developers can run `node dist/cli.js --help` directly. The package provides both `keyper` and `fkeyper`. If a global command conflicts, install locally and use `npm exec -- fkeyper`.

> [!IMPORTANT]
> The TypeScript edition uses a separate `~/.fine-keyper/keyper-v2.db`. It does not read, migrate or remove the earlier `vault.db`. Retain your backups, initialize a new vault and enter credentials again.

### 2. Open the vault

```sh
keyper init
keyper ui
```

The CLI and native dialogs follow the system language. The dashboard follows your browser unless you select a language using the globe menu. Choose **System language** to return to automatic selection. Supported languages are English, Simplified Chinese, Japanese, Korean, Spanish and French. Use `KEYPER_LANG` (`en`, `zh`, `ja`, `ko`, `es`, `fr`) to override the CLI and native dialogs.

On macOS and Windows, enter and confirm your password in one secure window. Use `--terminal` for hidden terminal input. Linux desktops can use Zenity. SSH and headless sessions use hidden terminal input.

On Windows, run `keyper doctor --json` in the same session if no window appears. The `windows_dialog` field checks the local desktop and builds the password form without showing it. See [Windows dialog diagnostics](docs/access.md#windows-dialogs).

Choose a unique passphrase of at least 12 characters. Keep it safe. There is no password reset. Both `keyper ui` and `keyper ui start` open [the dashboard](http://127.0.0.1:17861) on a desktop. Use `--no-open` to skip the browser or `--port 17862` to choose a different port. SSH and headless sessions only print the address. Leave the terminal open while using the dashboard. Use `keyper init --manual` on a fresh installation to skip OS storage.

To keep the dashboard running after closing your terminal, use the following commands instead of the foreground `keyper ui`.

```sh
keyper ui start    # Start in the background and print the local URL
keyper ui status   # Show the URL and PID again
keyper ui stop     # Stop the dashboard and its optional peer socket
```

Repeated starts with the same socket settings return the existing address. Each command supports `--json`. Use `keyper ui start --socket PATH` for [cross-account access](docs/access.md#delegate-to-another-os-account). Stop ends the browser session. To suspend keyring-backed use as well, run `keyper lock` before stopping. If a request is active, finish it and try again. Use the original terminal to stop `keyper unlock` or an older service.

**Templates** lets you create, edit and delete personal templates or customize and restore the built-in examples. Import YAML or paste it, then attach a Python file if needed. Store credential references only. Edits are encrypted in this vault and follow the dashboard password setting. The CLI’s built-in examples stay unchanged.

**Use template** copies the YAML and its description into an independent draft. **Actions** shows the purpose, destination, credential and inputs. Add an optional `description` to explain what the action does. Check the YAML name before saving in **Actions**. Saving over an existing action revokes its approval. Editing the template itself leaves actions and approvals untouched.

**Pending approvals** shows tickets for proposals, individual runs and credential changes. The list and review dialog count down to expiry and highlight the last minute. The **Expired** tab keeps the last 128 expired tickets for reference. Submit a new request to continue.

**Settings → Verify each dashboard change** is off by default. Sign-in lasts up to **24 hours** across reloads and tabs in the same browser. Locking, signing in again or restarting the service ends the old session. Anyone using this signed-in browser can edit permissions and reveal Manual credentials while verification is off. Enable verification to require the password for writes, runs and Manual reveals. When approving a ticket, an explicit role approval mode takes precedence. Changing the switch always requires the password. CLI authentication is separate. Managed credentials cannot be revealed.

![Local dashboard showing four fictional credentials in light mode](docs/images/credentials.png)

### 3. Try an approved action

In a second terminal, create a Managed credential. If you installed the tarball, use the dashboard template or save the output of `keyper provider show github` as `providers/github.yaml` in a local folder first. Use a scoped GitHub token **only at the hidden prompt**. The sample calls `GET https://api.github.com/user` and returns only `login` and `id`.

```sh
keyper add github --mode managed --fields token --group work
keyper action import providers/github.yaml
keyper action test github.example
keyper action approve github.example
keyper run github.example --json
```

For one password prompt and one confirmation, replace the three action commands above with `keyper action import providers/github.yaml --approve`. Review the full snapshot, then press Enter or type **y**. The separate `test` command checks the binding without sending a request. Commands and all Python actions require typing the exact action name in a private terminal. Injected Python also requires `--allow-plaintext`.

You can also save the YAML under **Actions → New action**, then select **Review** on the saved draft to approve this HTTPS action.

### 4. Teach an agent

```sh
keyper skill install --all
keyper skill status
keyper roles --json
```

**Let the agent launch setup.** Ask it to connect a provider, for example OpenRouter. It checks `keyper doctor --json` and skips completed steps.

| Agent launches | You provide on this machine | Agent receives |
| --- | --- | --- |
| `keyper init --prompt --json` for an empty vault | Set and confirm the password in a secure system window | Initialization status |
| `keyper role setup --json` when unassigned | Sign in, name the role and confirm permissions in the local form | `createdRole` on the ticket |
| `keyper --role codex credential setup openrouter --fields token --json` when missing and permitted | Enter the API key in a masked local form and save | Credential name and status |

The agent waits on each ticket, then continues with the assigned name. The forms open automatically on a local desktop. Use the returned `reviewUrl` on the service machine if needed. Never paste a password or key into chat. [Permissions and fallbacks](docs/access.md)

**Choose a named role first.** Follow the user's assignment. Otherwise run `keyper roles --json` to see the named roles and effective permissions available to this OS account. Use a clear match for the agent and task. If several fit, ask the user to choose. If unassigned and none fits, launch the ticketed role form. **The default role requires explicit user consent for this task.** A missing role, empty list, error or denial never grants consent.

Tell Codex “Use Fine Keyper as `codex`.” The agent states the role and checks `keyper --role codex permissions --json` before acting.

The Skill contains no credentials. See [discovery paths and troubleshooting](docs/agents.md).

## Agent requests

With no policies, every new request waits for review. This independent example assumes the `github` credential exists and the action name is unused. The owner sets the rule once in a private terminal.

```sh
keyper policy add github-user --credential github --host api.github.com --method GET --path /user
```

This example assumes the user assigned `codex` and permits action requests.

```sh
keyper --role codex action request providers/github.yaml --json
```

### What happens when an agent requests approval?

Built-in HTTPS requests that need review normally open a dialog on submission or execution. For an existing pending ticket, the agent can also run `keyper --role codex approve ID --json` with the original role to bring up the same request. No watcher is needed.

**On a desktop**, the command waits while you review the request on the computer running Keyper. When a local service handles the request, the dialog appears on the service desktop. Check the requesting role, action, credential name, description, HTTP method and destination. Open **Details** to inspect inputs, fingerprint and source.

| Your choice | What happens next |
| --- | --- |
| Allow future calls | Authorizes this action version without sending a request. Each run still follows the role’s key-use permission. |
| Allow once | Grants one use. If the original `run` is still waiting, it resumes once. |
| Reject | The ticket becomes `rejected` and the agent receives a rejection error. |
| Later, close or timeout | The ticket remains `pending` until decided or expired. The dialog waits at most two minutes. |

**Ask for approval** opens a separate secure vault password prompt after you click approve. **Passwordless approval** needs only your click. **The standalone `approve ID` command never runs the action.** If the original `run` already returned, the agent resumes an approved single use with the same role, inputs and `--ticket ID`.

### How do I approve on headless Linux?

**Step 1. The agent requests review with the same command on every platform.** Submission and ticket creation stay the same. Here the agent uses the original role and an example ticket ID.

```sh
keyper --role codex approve a1b2c3d4e5f60718293a4b5c --json
```

With a desktop, Keyper opens a review dialog. Without a desktop, over SSH or on Linux without Zenity, Keyper tells the agent that the machine owner must confirm in a private terminal. With `--json`, `status` stays `pending`, `message` explains the next step and `ownerCommand` contains the complete command with the ticket ID filled in.

**Step 2. The machine owner confirms.** The agent passes the command to you. Run it in your own private terminal with access to the same vault. Authenticate when prompted and review the request before deciding. Both commands refer to the same ticket.

```sh
keyper approvals approve a1b2c3d4e5f60718293a4b5c --terminal
```

If you need the ID, run `keyper approvals list`. To decline, use `keyper approvals reject ID`. Tickets expire **15 minutes** after submission. The original `action request` or `run` can use `--wait --timeout 300` to wait five minutes. A timeout leaves the ticket open. Python, local commands and plaintext injection always require human terminal confirmation. [See review and resume instructions](docs/access.md#ask-and-wait).

## OS users, agent roles and per-use approvals

Tell Codex “Use Fine Keyper as `codex`.” In **Settings → Access & approvals**, configure the **Default role** and use **+** to add `codex`. For each operation choose **Deny**, **Ask for approval** (password each time), **Passwordless approval** (confirm each time) or **No extra approval**. Each named role starts with a copy of the default permissions. The default is the ceiling for every operation, including existing roles. Lowering a limit reduces any higher grants. Raising it does not restore them. Omit `--role` to use the default. Unknown roles and unspecified operations are denied. Role names are public. Any program running under the local account can select any role.

**Role requests** are disabled unless `role.add` is set to `ask` for the requester and the default. Run `keyper --role codex role request --json` to get a local `reviewUrl`. The owner opens it, names the role, optionally narrows the permissions and approves with the vault password. The agent reads `createdRole` with `keyper --role codex approvals status ID --json`.

**No assigned role yet?** The local agent runs `keyper role setup --json` and shares the returned `reviewUrl` and ticket. In the form that opens, name the role, review permissions and approve with your password. The agent waits using `keyper approvals status ID --wait --timeout 300 --json`. It gets the name in `createdRole` without asking you to type it again.

Review the highlighted increases and check the confirmation box before saving. Converting a legacy configuration removes other accounts and reviewers. Applying or resetting permissions clears open tickets and revokes policy approvals. You can also apply an [access file](examples/access.yaml) from a private terminal. Skip this command if you configured roles in the dashboard.

```sh
keyper access apply examples/access.yaml
```

Once you assign `codex`, the agent checks its permissions before running the approved action you requested.

```sh
keyper --role codex permissions key.use --json
keyper --role codex run github.example --wait --timeout 300
```

The example requires confirmation for runs with or without a named role. The `codex` role requires a password to approve a new action (`ask`), a single confirmation per run (`ask_no_password`) and denies key deletion. Built-in HTTPS requests under either approval mode prompt on the owner desktop immediately. No watcher is required. Check whether the request covers one run or future calls. Open **Details** for inputs, fingerprint, ticket ID and source. Choose **Later** to keep the ticket pending. `--json` only changes the output format. Use `--json --terminal` for JSON without dialogs. The owner can run `keyper approvals watch --popup` once to revisit pending HTTPS tickets. New actions still need an authorized destination or human review. See [access controls and approvals](docs/access.md).

## Python extensions

Keep the action definition in YAML and the code in a separate `.py` file. In **Actions → New action**, load the YAML with `type: python` and no `script` field. Choose **Attach Python script** to load or paste the code. The CLI accepts the same pair with `--script`. Both editors save the complete source for review.

**Default Python actions** use `client.request` to fill an approved HTTPS template. Python can build nested objects and arrays such as chat `messages`. Keyper supplies the credential and filters the response before the script sees it. No pip install is needed.

**Trusted Python actions** can instead declare `inject: [key]`. After explicit plaintext approval, Keyper passes just the selected fields to `main` as a `secrets` dictionary. The script can store or transmit those values anywhere. Prefer the default for model calls.

Try the repository example with Python 3 and the `github` credential from Quick start. From the repository root, run the following commands in a private terminal.

```sh
keyper action import examples/python/github-repos.yaml --script examples/python/github-repos.py
keyper action test github.repos
keyper action approve github.repos
keyper run github.repos --input limit=5 --json
```

| Example | What it does | Files |
| --- | --- | --- |
| `model.chat` | Sends a non-streaming chat request with a dynamic message list. Set the endpoint and model first | [Python](examples/python/chat.py) · [YAML](examples/python/chat.yaml) |
| `local.sign` | Shows explicit plaintext injection for a local signature using a dedicated demo key | [Python](examples/python/trusted-sign.py) · [YAML](examples/python/trusted-sign.yaml) |
| `github.repos` | Pages through recently pushed public repositories and skips archived ones | [Python](examples/python/github-repos.py) · [YAML](examples/python/github-repos.yaml) |
| `gitlab.review` | Returns merge request IDs and a draft count for a project | [Python](examples/python/gitlab-review.py) · [YAML](examples/python/gitlab-review.yaml) |
| `hooks.notify` | Posts a build event signed locally with HMAC-SHA256. Replace the placeholder URL before approval | [Python](examples/python/signed-event.py) · [YAML](examples/python/signed-event.yaml) |

Import saves a **snapshot** of the script. Edit the files, re-import and approve again to update it. Python runs with your OS account's permissions. Review the entire script before approving it. See the [Python cookbook](docs/actions.md#python) for inputs, limits and signing details.

## Everyday commands

| Task | Command |
| --- | --- |
| Check installation and local service | `keyper doctor --json` |
| Create a retrievable secret | `keyper add personal --mode manual` |
| Reveal a Manual credential | Sign in to `keyper ui` → Credentials → Reveal. CLI retrieval is disabled. |
| Replace all fields and revoke related approvals | `keyper update github` |
| List metadata or groups | `keyper list` · `keyper group list` |
| Suspend access or remove a credential | `keyper disable github` · `keyper delete github` |
| Create and edit action YAML | `keyper action create work.profile --template github --credential github` |
| List templates | `keyper provider list` |
| Inspect recent events | `keyper audit list` |
| Suspend new runs | `keyper lock` |
| Unlock in the foreground when no dashboard is running | `keyper unlock` |

`keyper --help` lists commands. Use `--json` for automation. User-managed credentials, approvals and the last 500 audit events live in the encrypted database under `~/.fine-keyper`. Set `KEYPER_HOME` for a separate vault. Use one local vault per trusted OS account.

## Build and contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) for development, tests and the browser fixture. For templates and Python examples, see the [cookbook](docs/actions.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

[MIT](LICENSE) © Carson Xia
