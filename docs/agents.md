# Fine Keyper for agents · 智能体指南

Read the [Skill](../skills/fine-keyper/SKILL.md) and [failure handling](../skills/fine-keyper/references/usage.md). These are executable instructions for the caller, not permission to modify the vault.

| Client / installer ID | User discovery directory |
| --- | --- |
| Codex · `codex` | `~/.agents/skills` |
| Claude Code · `claude` | `~/.claude/skills` |
| Cursor / Grok Build · `cursor` | `~/.agents/skills` |
| Antigravity · `antigravity` | `~/.agents/skills` |
| DeepSeek Harness · `dsh` | `~/.agents/skills` |
| OpenCode · `opencode` | `~/.agents/skills` |
| Pi · `pi` | `~/.agents/skills` |
| Hermes · `hermes` | `~/.hermes/skills` |

Run `keyper skill install --all` or `keyper skill install --agent claude`. Re-run after updates. Check `keyper skill status`. Uninstall with `keyper skill uninstall --all` or use the same agent selector. **Shared roots affect all clients scanning them.** Modified and unmanaged folders are preserved. This targets default local homes. For custom profiles, copy the entire [skill directory](../skills/fine-keyper) into the configured discovery root. Restart the session. Client versions and settings can restrict discovery or shell access.

## Using an assigned role

**Choose a named role first.** Follow the user's assignment. Otherwise run `keyper roles --json` to see the named roles and effective permissions available to this OS account. Use a clear match for the agent and task. If several fit, ask the user to choose. If none fits, ask the user to create or assign one. **The default role requires explicit user consent for this task.** A missing role, empty list, error or denial never grants consent.

For example, if the user assigns `codex`, start with `keyper --role codex permissions --json`. Keep `--role codex` and any assigned trusted `--socket PATH` on all vault commands, including retries. If the role is missing or the operation is denied, stop and tell the user. Never change or drop the role to gain access.

**You may open the local dashboard** with `keyper ui start` or `keyper ui` without role flags. Hand control to the user. They sign in and manage roles in **Settings → Access & approvals** or via the CLI. Never use the browser session or change access settings yourself. Recheck permissions after the user finishes.

Both `ask` and `ask_no_password` require a fresh human decision. The owner enters the vault password for `ask` only. Approval covers one operation. Adding an action approves its definition. Each run follows `key.use` independently. With `allow`, execution still requires a valid action.

Never output a key through a CLI command or Python. Do not print, log, return, encode or include secret values in exceptions, stdout, stderr or chat. If a result appears to contain a secret, stop and report the exposure without quoting it. Never retry to bypass the output guard. See [access controls](access.md).

**Agents may initiate review.** For a pending HTTPS ticket, run `keyper --role codex approve ID --json` with the original role and ticket ID. This opens the owner's native prompt without granting access or running the action. The owner decides and enters the vault password for `ask`. Without a desktop or after dismissal, the ticket stays pending. Respect Later and never loop prompts. Python, local commands and plaintext injection still need the owner's terminal. Leave `approvals approve` and `action approve` to human reviewers.

On a desktop, `keyper --role codex action request FILE.yaml` and `keyper --role codex run NAME` can block while the owner reviews a built-in HTTPS ticket. Leave the dialog to the human. Never click it, fill a password or start a reviewer. Keep the original role and socket. Keep `--json` for structured output during desktop review. Add `--terminal` only when the workflow requires no dialogs. A human can review pending tickets separately.

Read the exit code and structured fields such as `status` and `ticket`. Error text and approval buttons follow the user's language. Never match a translated message to infer authorization.

Use `keyper --role codex run NAME --wait --timeout 300 --json`. A pending response is not a completed run. Check `keyper --role codex approvals status ID --json`. Resume an approved, unconsumed run with the same public inputs and `--ticket ID`. Never repeat a mutation to obtain its result. Do not select `--owner`, `--reviewer` or interact with approval prompts.

1. Check `keyper doctor --json` and expect `product: fine-keyper`. If the command name conflicts, check `fkeyper`.
2. List approved operations with `keyper --role codex action list --json`. Inspect `keyper --role codex action show NAME --json` for the request shape.
3. If a new capability is necessary, submit a reference-only YAML proposal for the intended credential and destination with `keyper --role codex action request FILE.yaml --json`. Use `--script FILE.py` for a separate Python script. Only built-in HTTPS can qualify for automatic approval. Exit 0 may mean **pending**. For `pending`, follow the review steps above. Report conflicts and unapproved drafts. Never rename and retry to bypass review.
4. Run only the operation the user requested. Pass public string inputs with `--input name=value`. For example, `keyper --role codex run gitlab.example --input project=123 --json`.
5. **Agents can request and run actions.** Perform delegated management operations only with explicit user intent and the corresponding permission. Never import, decide tickets, change policy, enter confirmation text or use dashboard sessions. On failure read structured stderr. Never retrieve a password or use `get`. Ask the owner to unlock or approve locally. Never retry non-idempotent calls blindly.

`plaintext: true` identifies a program or Python script that receives plaintext. Only run it when the user intends that specific action. Prefer a matching approved HTTPS template. Keyper supplies `secrets` internally. Never provide it through `--input` or ask the owner to paste it.

## 中文

**优先使用具名角色。** 已指定角色时沿用该角色。未指定时，Agent 先运行 `keyper roles --json`，查看当前系统账号可用的角色及实际权限，选择与自身和任务明确匹配的角色。多个角色都合适时请用户选择，没有合适角色时请用户创建或分配。**只有用户明确同意本次使用缺省角色，Agent 才能省略 `--role` 执行业务操作。** 未指定、查询失败、列表为空或权限不足都不代表同意。

例如，用户指定 `codex` 时，先执行 `keyper --role codex permissions --json`。后续申请、查询、运行和重试均保留 `--role codex` 和用户指定的可信 `--socket PATH`。角色不存在或权限不足时，停止并告知用户缺少哪项权限，不能换角色或退回缺省角色重试。

**Agent 可以打开本机管理页。** 运行 `keyper ui start` 或 `keyper ui` 时不带角色参数。打开后交给用户登录，由用户本人通过「设置 → 权限与审批」或命令行创建角色和管理权限。Agent 不得操作浏览器会话或自行授权。用户配置完成后，重新检查权限。

`ask` 和 `ask_no_password` 都要逐次等待人工批准，只有前者要求所有者输入保险箱密码。每次批准只处理本次申请。批准新增动作只授权该版本，运行时单独检查 `key.use`。`allow` 仍要验证动作授权。

禁止通过命令行或 Python 输出密钥，包括打印、日志、异常、返回值和编码后的内容。若结果疑似包含密钥，立即停止，只报告风险，禁止复述或尝试绕过拦截。[配置说明](access.zh-CN.md)

**Agent 可以发起审批。** 对自己提交的待审 HTTPS 票据，Agent 可以保留原角色，运行 `keyper --role codex approve ID --json` 唤起所有者桌面的确认框。该命令不会自行批准或执行动作。由用户点击决定，`ask` 还需输入保险箱密码。无桌面或关闭窗口时保持待审。用户选择「稍后」后不要反复弹窗。Python、本地命令和明文注入仍需用户在私人终端审核。`approvals approve` 和 `action approve` 留给人工审阅者。

桌面环境下，`keyper --role codex action request FILE.yaml` 或 `keyper --role codex run NAME` 可能当场等待所有者确认内置 HTTPS 票据。Agent 可以发起审批、等待并运行获批动作，不得代点窗口、输入口令或启动审批程序。使用 `--json` 获取结构化结果时，桌面仍可弹窗。只有明确需要跳过弹窗时才加 `--terminal`。待定票据可由人另行审核。

读取退出码和 `status`、`ticket` 等结构化字段。错误提示和审批按钮会随语言变化，不要通过匹配提示文案判断是否获批。

用 `keyper --role codex run NAME --wait --timeout 300 --json` 等待。返回 `pending` 时可用 `keyper --role codex approvals status ID --json` 查询。仅在用钥请求获批且未消费时，携带原参数和 `--ticket ID` 继续。修改类请求批准时已执行，不能重复。不要使用 `--owner`、`--reviewer` 或代点审批。管理操作必须有用户明确指令和对应权限。

**Agent 可以提交申请、运行已批准的动作。** 缺少所需能力且已明确目标和凭据时，准备只含字段引用的 YAML，执行 `keyper --role codex action request FILE.yaml --json`。独立脚本可带 `--script FILE.py`，需人工审核。只有内置 HTTPS 模板可按规则自动获批。退出码为零不代表获批。收到 `pending` 后按上文发起或等待人工审核。同名冲突或已存在未批准草稿时，报告名称并停止。禁止导入、代替用户决定、改规则、代填确认、使用面板会话或换名重试。

`plaintext: true` 表示程序或 Python 脚本可接收明文。仅在用户明确要运行该操作时使用。优先选用合适的已批准 HTTPS 模板。`secrets` 由 Keyper 在内部传入，切勿通过 `--input` 提供或要求用户粘贴。

使用 `keyper skill install --all`，或通过 `--agent claude` 等选择目标。六种客户端共用目录，安装和卸载会同时影响读取该目录的客户端。安装器保留用户修改和已有同名文件夹。自定义目录请手动复制整个 Skill 文件夹。安装后重新打开会话。

先用 `doctor --json` 核对命令，确认角色和权限后再用 `action list --json` 查找已批准操作。通过 `action show NAME --json` 核对目标和副作用。只传公开参数，禁止向用户索取明文或调用 `get`。遇到锁定、缺失或未批准时，让所有者在本地处理。写操作超时后先确认服务端结果。
