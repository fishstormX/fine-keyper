# 系统用户、模型角色与审批

[English](access.md) · [配置示例](../examples/access.yaml) · [安全边界](../SECURITY.md)

## 给 Codex 分配角色

角色名可以明文告诉模型，例如「本次用 Fine Keyper 的 codex 角色执行」。先由所有者把角色分配给系统账号。调用者不能选择未分配的角色，但同一系统账号下的程序可以选择该账号获分配的任一角色。需要隔离互不信任的模型时，请使用不同系统账号。

## 在管理页设置权限

启用前先更新所有二进制并重启服务。旧版不能打开已启用权限配置的目录数据。面板和命令行共用同一份配置。

1. 所有者登录 `keyper ui`，打开 **设置 → 权限与审批**。选择 `self` 表示运行面板的系统账号，或点「系统用户」旁的 **+** 添加本机已有的账号，例如 `root`。这里不会创建系统账号，也不会自动开放跨账号连接。
2. 逐项选择权限。例如「新增动作」和「使用密钥」选「需要审批」，「删除密钥」选「不允许」。新增账号和角色初始均为「不允许」。
3. 点「模型角色」旁的 **+** 添加 `codex`，选中要分配的账号，设置角色权限。每一行下方会预览实际权限。要禁止不带角色的调用，在系统用户下勾选「必须指定角色」。「审批人」只应授予独立的人工审核账号。
4. 点「核对变更」，检查本机账号 ID、修改项和受影响的票据。输入保险箱口令后点「保存权限」。只有登录面板的所有者可以操作。若其他会话修改了权限，请刷新后重新核对。

保存变更或「恢复默认」会整体替换授权、取消未完成的审批票、撤销策略自动批准，并把待审动作转为普通草稿。已有人工批准仍受新用钥权限限制。「恢复默认」会移除所有账号与角色分配。

## 在命令行设置权限

在私人终端检查[示例文件](../examples/access.yaml)，再执行以下命令。已用面板配置时跳过 `access apply`，避免覆盖现有设置。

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
| `key.add`、`key.update` | `add NAME`、`update NAME` | 新增、覆盖自动凭据，密钥由人在隐藏输入提示中录入 |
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
keyper --role codex action request providers/github.yaml --wait --timeout 300
keyper --role codex run github.example --wait --timeout 300
```

申请先写入待定票据。保险箱能读取审阅信息时，需要人工确认的内置 HTTPS 动作会立即在所有者桌面弹窗。`key.use: ask` 的 HTTPS 动作每次运行也会弹窗。系统密钥库可用时，单条命令就能完成，**无需启动 watch**。通过已解锁的本地服务调用时，弹窗出现在服务所在的桌面，调用方不能代为点击或回传审批决定。配置 access 后只有 `ask` 触发同步弹窗。`allow` 下未命中策略的新动作仍须另行人工审核。

标题会标明是授权**后续调用**还是**仅本次请求**。摘要显示申请人、动作名、HTTPS 主机、方法和凭据名。批准前请点「查看详情」，核对具体路径、公开参数、指纹、票号与完整源码。展开和收起不会更换票据或重置倒计时。Linux 使用 Zenity 时会在同一时限内切换视图。源码和公开参数中不能包含密钥。审批窗口不会索要口令。

- **批准** 记为人工批准。动作申请返回 `approved`，用钥申请获批后立即继续执行且只消费一次。动作或凭据版本变化会使审批失效。接受弹窗批准前，CLI 也会重新检查提交的文件和独立脚本。
- **拒绝** 返回拒绝错误，票据记为 `rejected`。
- **稍后**、关闭或超时返回 `pending` 和票号。窗口最多等待两分钟，也受指定超时和票据有效期限制。已有弹窗结果时直接返回。

没有弹窗时，默认立即返回待定票据。加 `--wait` 才继续等待，默认 300 秒。超时**不会取消申请**。重试前先查状态。票据自提交起 15 分钟有效，最多保留 256 张。过期动作可能仍保留为草稿。未配置 access 且保险箱锁定时，可以先加密收件，此时还没有票号，解锁后再查动作列表。

### 语言

原生窗口跟随显示它的进程所在系统的语言。通过本地服务调用时，弹窗由所有者的服务显示，即使申请人来自其他账号也一样。启动服务前可设置 `KEYPER_LANG` 指定语言。可选 `zh`、`en`、`ja`、`ko`、`es`、`fr`。地区变体按语言匹配，未匹配时回退到英语。管理页会在当前浏览器记住手动选择。选择「跟随系统」后，管理页恢复跟随浏览器语言。

### 桌面与终端输入

macOS 和 Windows 上，`keyper init` 在同一个安全窗口输入并确认主口令。管理命令需要口令或录入凭据时，单独打开隐藏输入窗口。回车提交，Esc 或取消会终止本次输入。Linux 使用终端隐藏输入，安装 Zenity 后支持 HTTPS 审批弹窗。

使用 `--terminal` 强制走终端。SSH、无桌面会话、Windows 服务和 Server Core 也跳过弹窗。原生输入不可用时自动回退到交互终端隐藏输入，不能通过管道传口令。以 `--terminal` 启动的服务也不会弹窗。`--json` 只控制输出格式。即使重定向标准输出，安全输入和审批弹窗也照常工作。需要 JSON 输出且不弹窗时，使用 `--json --terminal`。此时需要口令的命令仍须在交互终端中执行。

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

可选的 `keyper approvals watch` 用于前台终端审核，本地跟随数据库变更，跨账号连接只在保险箱修订号变化时刷新队列，Ctrl+C 退出。所有者要补审时，运行一次 `keyper approvals watch --popup` 即可。它只处理当前可弹窗的 HTTPS 票据，跳过正在弹窗的票据，处理完就退出。委派审批人仅通过终端显式审核。

登录后的面板「待处理动作」与 CLI 共享 HTTPS 申请状态。单次用钥和凭据管理票据可通过 CLI 审核。所有 Python 和本地命令都必须在终端逐字输入动作名，带 `inject` 的 Python 还需使用 `keyper approvals approve ID --allow-plaintext`。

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

服务从系统获取连接方的 UID 或 SID。委托审批仅允许明确授权的系统账号，不能携带角色，也不能审核同一系统账号提交的申请。当前本机账号已被配置为审批人时，可用 `approvals list --reviewer` 或 `approvals watch --reviewer`。所有者仍可用口令独立人工审批。审批人有权批准以服务账号执行的代码，只授权给可信人员，不要让 Agent 运行在审批人账号下。
