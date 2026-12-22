# 系统用户、模型角色与审批

[English](access.md) · [配置示例](../examples/access.yaml) · [安全边界](../SECURITY.md)

## 给 Codex 分配角色

角色名可以明文告诉模型，例如「本次用 Fine Keyper 的 codex 角色执行」。先由所有者把角色分配给系统账号。调用者不能选择未分配的角色，但同一系统账号下的程序可以选择该账号获分配的任一角色。需要隔离互不信任的模型时，请使用不同系统账号。

在私人终端检查[示例文件](../examples/access.yaml)，再执行以下命令。应用配置会整体替换授权、取消未完成的审批票、撤销策略自动批准，并把待审动作转为普通草稿。已有人工批准仍受新用钥权限限制。先更新所有二进制并重启服务。旧版不能打开已启用权限配置的目录数据。

```sh
keyper access apply examples/access.yaml
keyper access show
keyper --role codex permissions --json
keyper --role codex permissions key.use --json
```

`self` 表示应用配置的系统账号，其他用户必须在本机存在。配置生效时解析到 UID 或 SID。回收系统账号前请检查授权。启用配置后，未知账号、缺失的操作、未分配的角色默认拒绝。`require_role: true` 要求必须指定角色，否则不带角色时使用账号自身权限。账号和角色取更严格的一档，例如账号要求审批，即使角色写了 `allow` 仍需审批。

| 权限 | CLI | 范围 |
| --- | --- | --- |
| `action.add` | `action request FILE` | 仅申请新动作，不能覆盖同名内容 |
| `action.delete`、`action.disable` | `action delete NAME`、`action disable NAME` | 删除动作或撤销批准 |
| `key.use` | `run NAME` | 通过已批准的动作使用密钥 |
| `key.add`、`key.update` | `add NAME`、`update NAME` | 新增、覆盖自动凭据，密钥仍由人在隐藏的终端提示中录入 |
| `key.delete`、`key.enable`、`key.disable` | `delete NAME`、`enable NAME`、`disable NAME` | 管理自动凭据 |
| `key.read` | `permissions key.read` | 委托调用始终拒绝，不能在配置中授予 |

**授权范围是整个保险箱。** 已分配账号可以查看凭据元数据和动作定义。不同业务需要不同密钥范围时，请分开保险箱。授予覆盖或删除前请考虑对其他调用者的影响。

- `deny` 禁止，`ask` 逐次审批，`allow` 无需额外审批。
- `action.add: allow` 允许新动作在命中[目标策略](actions.zh-CN.md#申请与策略)时立即生效。未命中仍需人工批准。`ask` 即使命中也必须人工复核。所有 Python 和本地程序的源码授权始终由人确认，明文 Python 还需单独同意。
- `key.use: ask` 每次执行都申请，包括已批准的动作。`allow` 也会校验动作授权、凭据状态与指纹。
- 所有者可在私人终端通过 `keyper audit list --owner` 查看审计、`keyper update NAME --owner` 维护凭据或 `keyper action disable NAME --owner` 撤销动作。必须输入保险箱口令，不能与角色或跨账号连接混用。导入、手动提取、策略及权限管理保留所有者认证。`keyper access reset` 恢复原有流程。未配置时保留原有策略、人工审核和已批准动作的运行方式。
- 配置启用后需系统密钥库可用或服务处于解锁状态。锁定时的匿名收件箱无法确认身份，因此关闭。未配置权限时仍可离线加密排队，解锁后由人审核。

## 申请、等待与恢复

```sh
keyper --role codex action request providers/github.yaml --wait --timeout 300 --json
keyper --role codex run github.example --wait --timeout 300 --json
```

只传公开参数。省略 `--wait` 时，需审批的请求立即返回 `pending` 和票号。默认等待 300 秒，超时返回待定票，**不会取消申请**。审批人可拒绝。票据自提交起 15 分钟有效，最多保留 256 张。动作过期后可能仍以草稿形式保留，所有者可以另行审核。

```sh
keyper --role codex approvals status ID --json
keyper --role codex run github.example --ticket ID --json
```

等待中的用钥请求获批后会自动继续。未等待时，使用相同账号、角色、动作和公开输入，带 `--ticket ID` 继续执行。票据绑定动作快照与凭据版本，在实际执行前一次性消费。调用失败也不能重用。修改类请求获批时已由审批端执行，不要重复提交删除或覆盖命令。

## 在另一个终端审批

所有者可以在另一私人终端输入口令，检查请求内容、完整动作源码及公开参数，选择批准或拒绝。

```sh
keyper approvals list
keyper approvals show ID
keyper approvals approve ID
keyper approvals reject ID
```

运行 `keyper approvals watch --popup` 开启前台监听，保持终端打开。较短的 HTTP 和管理请求会弹出系统对话框，支持 macOS、装有 Zenity 的 Linux，以及具备 PowerShell 和 Windows Forms 的 Windows。弹窗不可用、内容过长或涉及代码时回到终端复核。明文 Python 需使用 `approvals approve ID --allow-plaintext`，固定程序和明文 Python 都要求逐字输入动作名。Ctrl+C 停止监听。动作申请也可在登录后的面板审核，单次用钥和密钥管理审批使用 CLI。

### 委托另一系统账号

以下示例假设 Unix 主机存在 `builder` 和 `root`，由后者审核前者的请求。Keyper 不会自动授予 root 审批权，有主机管理权限的人仍能控制机器。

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

应用配置后，所有者运行 `keyper unlock --socket /run/keyper/service.sock`。选择一个已存在、仅服务所有者可写、调用者可遍历的可信目录。禁止共享保险箱目录和会话文件。Windows 两侧的 `--socket` 都改用专属管道名，例如 `team`。只连接可信所有者启动的服务。

```sh
# builder
keyper --socket /run/keyper/service.sock --role codex permissions --json
# root 在另一终端
keyper --socket /run/keyper/service.sock approvals list
keyper --socket /run/keyper/service.sock approvals approve ID
```

服务从系统获取连接方的 UID 或 SID。委托审批仅允许明确授权的系统账号，不能携带角色，也不能审核同一系统账号提交的申请。当前本机账号已被配置为审批人时，可用 `approvals list --reviewer` 或 `approvals watch --reviewer --popup`。所有者仍可用口令独立人工审批。审批人有权批准以服务账号执行的代码，只授权给可信人员，不要让 Agent 运行在审批人账号下。
