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

## Connecting a provider

Use Fine Keyper from the first mention of provider setup, login, API credentials or signing, even if the user says “I’ll give you the key.” Tell them to keep it out of chat. Resolve the role first, then check permissions and existing actions. If an action is pending, continue its review. If a credential is missing, let the owner enter it locally in the dashboard and refer to it by name. Never look through files, environment variables or history for secret values.

## Using an assigned role

**Choose a named role first.** Follow the user's assignment. Otherwise run `keyper roles --json` to see the named roles and effective permissions available to this OS account. Use a clear match for the agent and task. If several fit, ask the user to choose. If none fits, offer the owner a role setup link or request a new role with permission. **The default role requires explicit user consent for this task.** A missing role, empty list, error or denial never grants consent.

For example, if the user assigns `codex`, start with `keyper --role codex permissions --json`. Keep `--role codex` and any assigned trusted `--socket PATH` on all vault commands, including retries. If the role is missing or the operation is denied, stop and tell the user. Never change or drop the role to gain access.

**Requesting a role.** Check `permissions role.add` under the assigned role. With `ask`, run `keyper --role codex role request --json` once and pass the owner the `reviewUrl` and ticket. Only the owner can name the role, reduce its default grants and approve with the vault password. Use `keyper --role codex approvals status ID --json` with the original identity to obtain `createdRole` after approval. State the new name and verify its permissions. For unassigned local setup, run `keyper role setup --json` once. Immediately send the user the exact `reviewUrl` and `ticket`. Wait with `keyper approvals status ID --wait --timeout 300 --json`, then read `createdRole`. Keep the original ID on timeout. Never use a static URL, fill out the form or ask the owner to repeat the name. Setup does not permit business operations as default or retries after a denial.

**You may open the local dashboard** with `keyper ui start` or `keyper ui` without role flags. Hand control to the user. They sign in and manage roles in **Settings → Access & approvals** or via the CLI. Never use the browser session or change access settings yourself. Recheck permissions after the user finishes.

Both `ask` and `ask_no_password` require a fresh human decision. The owner enters the vault password for `ask` only. Approval covers one operation. Adding an action approves its definition. Each run follows `key.use` independently. With `allow`, execution still requires a valid action.

Never output a key through a CLI command or Python. Do not print, log, return, encode or include secret values in exceptions, stdout, stderr or chat. If a result appears to contain a secret, stop and report the exposure without quoting it. Never retry to bypass the output guard. See [access controls](access.md).

**Agents may initiate review.** Submitting or running a built-in HTTPS action may already open a dialog on the owner's desktop. For an existing pending ticket, `keyper --role codex approve ID --json` can reopen that review under the original role. The owner checks the role, action, credential name and destination, then approves, rejects or defers. Approval under `ask` requires a separate secure password prompt. Never interact with the dialog. Respect **Later**, closing and timeout. Only reopen a dismissed dialog at the user's request.

**Headless Linux, SSH or missing Zenity.** Use the same `keyper --role codex approve ID --json` command as on a desktop. Do not skip this step because you expect no display. When `status` is `pending` and `next` is `owner_confirmation` or `owner_plaintext_confirmation`, tell the owner the action, ticket ID, `message` and complete `ownerCommand`. The owner must run the second command in a private terminal for the same vault. Never run it yourself, request the password or hide a plaintext warning. The original ticket expires 15 minutes after submission. Role requests also support `--wait`. Omit it to share the link immediately. `approve ID` never executes the action.

Read the exit code and structured fields such as `status` and `ticket`. Error text and approval buttons follow the user's language. Never match a translated message to infer authorization.

Use `keyper --role codex run NAME --wait --timeout 300 --json`. A pending response is not a completed run. Check `keyper --role codex approvals status ID --json`. Resume an approved, unconsumed run with the same public inputs and `--ticket ID`. Never repeat a mutation to obtain its result. Do not select `--owner`, `--reviewer` or interact with approval prompts.

1. Check `keyper doctor --json` and expect `product: fine-keyper`. If the command name conflicts, check `fkeyper`.
2. List approved operations with `keyper --role codex action list --json`. Inspect `keyper --role codex action show NAME --json` for the request shape.
3. If a new capability is necessary, submit a reference-only YAML proposal for the intended credential and destination with `keyper --role codex action request FILE.yaml --json`. Use `--script FILE.py` for a separate Python script. Only built-in HTTPS can qualify for automatic approval. Exit 0 may mean **pending**. For `pending`, follow the review steps above. Report conflicts and unapproved drafts. Never rename and retry to bypass review.
4. Run only the operation the user requested. Pass public string inputs with `--input name=value`. For example, `keyper --role codex run gitlab.example --input project=123 --json`.
5. **Agents can request and run actions.** Perform delegated management operations only with explicit user intent and the corresponding permission. Never import, decide tickets, change policy, enter confirmation text or use dashboard sessions. On failure read structured stderr. Never retrieve a password or use `get`. Ask the owner to unlock or approve locally. Never retry non-idempotent calls blindly.

`plaintext: true` identifies a program or Python script that receives plaintext. Only run it when the user intends that specific action. Prefer a matching approved HTTPS template. Keyper supplies `secrets` internally. Never provide it through `--input` or ask the owner to paste it.

## 中文

**接入服务时就先用 Fine Keyper。** 即使用户说「接入 OpenRouter，我会给你 key」，也要先提醒用户不要把密钥发到聊天里。按下方流程确认角色，再查权限和已有动作。动作待审时继续原审批，缺少凭据时请用户在本机管理页录入，Agent 只需知道凭据名。不要翻查文件、环境变量或历史记录来获取密钥值。

**优先使用具名角色。** 已指定角色时沿用该角色。未指定时，Agent 先运行 `keyper roles --json`，查看当前系统账号可用的角色及实际权限，选择与自身和任务明确匹配的角色。多个角色都合适时请用户选择，没有合适角色时，可向用户提供创建入口，或在获得授权后发起角色申请。**只有用户明确同意本次使用缺省角色，Agent 才能省略 `--role` 执行业务操作。** 未指定、查询失败、列表为空或权限不足都不代表同意。

例如，用户指定 `codex` 时，先执行 `keyper --role codex permissions --json`。后续申请、查询、运行和重试均保留 `--role codex` 和用户指定的可信 `--socket PATH`。角色不存在或权限不足时，停止并告知用户缺少哪项权限，不能换角色或退回缺省角色重试。

**Agent 可以申请新角色。** 用已分配角色查询 `permissions role.add`。结果为 `ask` 时，执行一次 `keyper --role codex role request --json`，把 `reviewUrl` 和票号交给用户。用户亲自命名、核对或收紧缺省权限，输入保险箱密码批准。Agent 用原身份执行 `keyper --role codex approvals status ID --json`，获批后读取 `createdRole`，说明新角色名并复查权限。本机尚未分配角色时，执行一次 `keyper role setup --json`，立即将完整的 `reviewUrl` 和 `ticket` 发给用户。随后用 `keyper approvals status ID --wait --timeout 300 --json` 等待，获批后读取 `createdRole`。超时继续用原票号查询。不要拼静态链接、代填或让用户回传角色名。此流程不授权使用缺省角色执行业务操作，拒绝后禁止换路径重试。

**Agent 可以打开本机管理页。** 运行 `keyper ui start` 或 `keyper ui` 时不带角色参数。打开后交给用户登录，由用户本人通过「设置 → 权限与审批」或命令行创建角色和管理权限。Agent 不得操作浏览器会话或自行授权。用户配置完成后，重新检查权限。

`ask` 和 `ask_no_password` 都要逐次等待人工批准，只有前者要求所有者输入保险箱密码。每次批准只处理本次申请。批准新增动作只授权该版本，运行时单独检查 `key.use`。`allow` 仍要验证动作授权。

禁止通过命令行或 Python 输出密钥，包括打印、日志、异常、返回值和编码后的内容。若结果疑似包含密钥，立即停止，只报告风险，禁止复述或尝试绕过拦截。[配置说明](access.zh-CN.md)

**Agent 可以发起审批。** 内置 HTTPS 动作在提交或运行时可能已弹窗。对于已存在的待审票据，可用原角色运行 `keyper --role codex approve ID --json` 重新唤起审批。所有者在桌面核对角色、动作、凭据名和目标地址，选择批准、拒绝或稍后。选择批准且权限为 `ask` 时会另开安全密码框。Agent 不得代为操作。用户选择稍后、关闭或超时后，只有用户要求才能再次弹窗。

**Linux 无桌面、缺少 Zenity 或通过 SSH 调用时**，Agent 仍先执行与桌面相同的 `keyper --role codex approve ID --json`，不能因预计没有窗口而跳过。若 `status` 为 `pending` 且 `next` 为 `owner_confirmation` 或 `owner_plaintext_confirmation`，请将动作名、票号、`message` 和完整的 `ownerCommand` 转告机器主人。第二条命令只能由主人在同一保险箱的私人终端执行。Agent 不得代为执行、索要密码或省略明文风险提示。票据自提交起 15 分钟有效。角色申请也支持 `--wait`，需要立即分享链接时省略该参数。`approve ID` 不会执行动作。

读取退出码和 `status`、`ticket` 等结构化字段。错误提示和审批按钮会随语言变化，不要通过匹配提示文案判断是否获批。

用 `keyper --role codex run NAME --wait --timeout 300 --json` 等待。返回 `pending` 时可用 `keyper --role codex approvals status ID --json` 查询。仅在用钥请求获批且未消费时，携带原参数和 `--ticket ID` 继续。修改类请求批准时已执行，不能重复。不要使用 `--owner`、`--reviewer` 或代点审批。管理操作必须有用户明确指令和对应权限。

**Agent 可以提交申请、运行已批准的动作。** 缺少所需能力且已明确目标和凭据时，准备只含字段引用的 YAML，执行 `keyper --role codex action request FILE.yaml --json`。独立脚本可带 `--script FILE.py`，需人工审核。只有内置 HTTPS 模板可按规则自动获批。退出码为零不代表获批。收到 `pending` 后按上文发起或等待人工审核。同名冲突或已存在未批准草稿时，报告名称并停止。禁止导入、代替用户决定、改规则、代填确认、使用面板会话或换名重试。

`plaintext: true` 表示程序或 Python 脚本可接收明文。仅在用户明确要运行该操作时使用。优先选用合适的已批准 HTTPS 模板。`secrets` 由 Keyper 在内部传入，切勿通过 `--input` 提供或要求用户粘贴。

使用 `keyper skill install --all`，或通过 `--agent claude` 等选择目标。六种客户端共用目录，安装和卸载会同时影响读取该目录的客户端。安装器保留用户修改和已有同名文件夹。自定义目录请手动复制整个 Skill 文件夹。安装后重新打开会话。

先用 `doctor --json` 核对命令，确认角色和权限后再用 `action list --json` 查找已批准操作。通过 `action show NAME --json` 核对目标和副作用。只传公开参数，禁止向用户索取明文或调用 `get`。遇到锁定、缺失或未批准时，让所有者在本地处理。写操作超时后先确认服务端结果。
