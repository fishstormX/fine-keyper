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

1. Check `keyper doctor --json` and expect `product: fine-keyper`. If the command name conflicts, check `fkeyper`.
2. List approved operations with `keyper action list --json`. Inspect `keyper action show NAME --json` for the request shape.
3. If a new capability is necessary, submit a reference-only YAML proposal for the intended credential and destination with `keyper action request FILE.yaml --json`. Use `--script FILE.py` for a separate Python script. Only built-in HTTPS can qualify for automatic approval. Exit 0 may mean **pending**. Stop on `status: pending`, a conflict, or an existing unapproved draft. Report the name. Never rename and retry to bypass review.
4. Run only the operation the user requested. Pass public string inputs with `--input name=value`. For example, `keyper run gitlab.example --input project=123 --json`.
5. **Agents submit requests and run approved actions.** Never import, approve, change policy, enter confirmation text or use dashboard sessions. On failure read structured stderr. Never retrieve a password or use `get`. Ask the owner to unlock or approve locally. Never retry non-idempotent calls blindly.

`plaintext: true` identifies a program or Python script that receives plaintext. Only run it when the user intends that specific action. Prefer a matching approved HTTPS template. Keyper supplies `secrets` internally. Never provide it through `--input` or ask the owner to paste it.

## 中文

**Agent 只提交申请、运行已批准的动作。** 缺少所需能力且已明确目标和凭据时，准备只含字段引用的 YAML，执行 `keyper action request FILE.yaml --json`。独立脚本可带 `--script FILE.py`，需人工审核。只有内置 HTTPS 模板可按规则自动获批。退出码为零不代表获批。收到 `pending`、同名冲突或发现未批准动作时，只报告名称并停止。禁止导入、批准、改规则、代填确认、使用面板会话或换名重试。

`plaintext: true` 表示程序或 Python 脚本可接收明文。仅在用户明确要运行该操作时使用。优先选用合适的已批准 HTTPS 模板。`secrets` 由 Keyper 在内部传入，切勿通过 `--input` 提供或要求用户粘贴。

使用 `keyper skill install --all`，或通过 `--agent claude` 等选择目标。六种客户端共用目录，安装和卸载会同时影响读取该目录的客户端。安装器保留用户修改和已有同名文件夹。自定义目录请手动复制整个 Skill 文件夹。安装后重新打开会话。

先用 `doctor --json` 核对命令，再用 `action list --json` 查找已批准操作。通过 `action show NAME --json` 核对目标和副作用。只传公开参数，禁止向用户索取明文或调用 `get`。遇到锁定、缺失或未批准时，让所有者在本地处理。写操作超时后先确认服务端结果。
