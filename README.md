# Fine Keyper

[![CI](https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml/badge.svg)](https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-5162cc)](LICENSE)
![Go 1.23.3+](https://img.shields.io/badge/Go-1.23.3%2B-087d98)
![macOS / Windows / Linux](https://img.shields.io/badge/macOS_·_Windows_·_Linux-252a3a)
[![Agent Skills](https://img.shields.io/badge/Agent_Skills-fine--keyper-6451ce)](skills/fine-keyper/SKILL.md)

> **Your agents can use your keys, but never see them.**

**English** · [简体中文](README.zh-CN.md) · [Action cookbook](docs/actions.md) · [Agent guide](docs/agents.md) · [Security model](SECURITY.md)

Fine Keyper is a local credential manager for developers, scripts and AI agents. Give a task a name like `github.example`, bind it to a credential and approve the exact request. The caller runs one command and receives the result. The token stays out of the prompt.

```console
$ keyper run github.example --json
{"id":12345,"login":"octocat"}
```

The example shows a filtered response. **Managed** credentials have no reveal operation. A trusted external command can receive plaintext by explicit approval. Only approve programs, scripts and services you trust. See the [security boundary](SECURITY.md) before granting access.

## Features

- **Two ways to store a credential.** Re-authenticate to reveal a Manual value, or choose Managed for action-only access. Group multiple named fields, add tags and rotate a set together.
- **Review before running.** The approved YAML fixes the destination, method and authentication. Editing an action or replacing its credential revokes approval.
- **Six starting templates.** GitHub, GitLab, OpenAI, HMAC, Python and a trusted command. Render headers, query parameters, form fields or JSON. Pass non-secret parameters at runtime.
- **A local dashboard.** Search credentials, inspect an action, manage approvals and review activity. Light and dark themes, English and Chinese. No account or hosted service.
- **One portable Skill.** Install the same instructions for eight agent clients. The CLI also works on its own.
- **Unattended operation.** The local OS keyring can unlock the managed compartment. A password works when a keyring is unavailable.

## Quick start

Use Git and **Go 1.23.3 or newer**. The dashboard and Skill are embedded. Node.js is only needed to change the UI. Python 3 is optional for Python actions.

### 1. Install from source

```sh
git clone https://github.com/fishstormX/fine-keyper.git
cd fine-keyper
```

**macOS / Linux**

```sh
sh scripts/install.sh
export PATH="$HOME/.local/bin:$PATH"
```

**Windows PowerShell**

```powershell
.\scripts\install.ps1
$env:Path = "$env:LOCALAPPDATA\FineKeyper\bin;$env:Path"
```

The installers use `fkeyper` if `keyper` is occupied. Use the printed executable name throughout. Add its directory to your profile for new terminals. To pick a different destination, set `KEYPER_BIN_DIR` or build manually with `go build -o ./keyper .` (Windows: `go build -o keyper.exe .`).

### 2. Open the vault

```sh
keyper init
keyper ui
```

Choose a unique passphrase of at least 12 characters. Keep it safe. There is no password reset. Open the printed `http://127.0.0.1:…` address and sign in. Leave the terminal open while using the dashboard. Use `keyper init --manual` on a fresh installation to skip OS storage.

![Local dashboard showing four fictional credentials in light mode](docs/images/credentials.png)

### 3. Try an approved action

From a second terminal at the repository root, create a Managed credential. Use a scoped GitHub token **only at the hidden prompt**. The sample calls `GET https://api.github.com/user` and returns only `login` and `id`.

```sh
keyper add github --mode managed --fields token --group work
keyper action import providers/github.yaml
keyper action test github.example
keyper action approve github.example
keyper run github.example --json
```

`test` checks the binding without sending a request. Inspect the full YAML before typing the action name to approve it. Prefer clicks? In the dashboard, create `github` with a `token` field, choose **Templates → github → Use template**, save, then review it in **Actions**.

### 4. Teach an agent

```sh
keyper skill install --all
keyper skill status
keyper action list --json
```

Start a new agent session. Try *“Use Fine Keyper to check which GitHub account my approved github.example action uses.”* The Skill contains no credentials. See [discovery paths and troubleshooting](docs/agents.md).

## Everyday commands

| Task | Command |
| --- | --- |
| Check installation and local service | `keyper doctor --json` |
| Create a retrievable secret | `keyper add personal --mode manual` |
| Reveal on a private terminal after authentication | `keyper get personal` |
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
