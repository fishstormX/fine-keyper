# 本机角色与审批

[English](access.md) · [配置示例](../examples/access.yaml) · [安全边界](../SECURITY.md)

## 给 Codex 分配角色

Agent 负责打开对应的设置窗口。你负责命名角色、填写凭据、确认授权和调整已有权限。使用前，Agent 应说明本次使用的角色并查询实际权限。权限不足时不能换角色重试。

**优先使用具名角色。** 已指定角色时沿用该角色。未指定时，Agent 先运行 `keyper roles --json`，查看当前系统账号可用的角色及实际权限，选择与自身和任务明确匹配的角色。多个角色都合适时请用户选择，未分配且没有合适角色时，Agent 直接发起带票号的角色创建流程。**只有用户明确同意本次使用缺省角色，Agent 才能省略 `--role` 执行业务操作。** 未指定、查询失败、列表为空或权限不足都不代表同意。

角色名可以公开。例如告诉 Codex「本次用 Fine Keyper 的 codex 角色执行」。具名角色的每项权限都受缺省角色对应权限限制，省略 `--role` 时使用缺省角色。未知角色和未配置的操作一律拒绝。同一账号下的程序均可选用任一角色。需要隔离互不信任的调用方时，请分开使用系统账号与保险箱。

## 在管理页设置权限

面板和命令行共用同一份配置。升级时先更新所有二进制并重启服务。

1. 所有者登录 `keyper ui`，打开 **设置 → 权限与审批**，选择「缺省角色」设置不传角色名时的权限。
2. 逐项配置。希望每次运行都审批时，把「使用密钥」设为「需要审批」或「免密审批」。动作版本本身的授权单独管理。
3. 点击「模型角色」旁的 **+** 添加 `codex`。新角色初始复制缺省权限，可按需收紧。调低缺省权限会同步收紧超限角色，调高不会自动恢复。
4. 点击「核对变更」，检查受影响的票据并保存。「管理页每次修改都验证密码」默认关闭，切换时始终需要密码。开启后，网页里的写入、运行动作与手动凭据提取都需要密码。批准票据时，角色明确指定的两种审批方式优先于此开关。命令行单独验证。所有者执行 `keyper add` 时，先验证保险箱密码，再录入各字段的密钥值。执行 `keyper action create` 或 `keyper action import` 仍需保险箱密码。

保存变更或「恢复默认」会整体替换授权、取消未完成的审批票、撤销策略自动批准，并把待审动作转为普通草稿。已有人工批准仍受新用钥权限限制。「恢复默认」会移除所有账号与角色分配。

权限从低到高依次为「不允许」「需要审批」「免密审批」「无需审批」。保存或恢复默认时，如果权限扩大，弹窗会高亮每项变化，需要勾选确认。旧配置中超限的具名角色在读取时即受限，导入超限 YAML 会被拒绝。同一浏览器的登录会话最长有效 24 小时，刷新或另开标签页可继续使用。锁定、重新登录或重启服务会使旧会话失效。

## 让 Agent 申请角色

1. 在设置中，给缺省角色和申请方开启「申请创建角色」。`role.add` 只有 `deny`（未配置时默认）和 `ask` 两档。旧版 `users` 格式不支持委派创建角色。
2. Agent 运行一次 `keyper --role codex role request --json`，保存票号并将 `reviewUrl` 交给用户。若本机通过系统密钥库提交，管理页未运行时会尝试后台启动并打开对应表单。请在运行服务的机器上打开链接。
3. 用户点链接或从「待审批」选择对应票据，核对申请人和票号，填写唯一角色名，检查或逐项调低缺省权限，勾选确认并输入保险箱密码。新角色可能比申请方的权限更高，上限是缺省角色。链接本身不含授权。也可在私人终端执行 `keyper approvals approve ID --terminal`，按完整缺省权限创建。
4. Agent 用原身份执行 `keyper --role codex approvals status ID --json`。批准后从 `createdRole` 取得角色名，重新核对权限再使用。票据有效期 15 分钟。需要立即分享链接时不要加 `--wait`。

### 本机首次创建角色

未分配角色的 Agent 直接运行一次 `keyper role setup --json`，不要带 `--role` 或 `--socket`。管理页未运行时会后台启动，并自动打开对应表单。先把返回的 `reviewUrl` 和 `ticket` 发给用户，再执行 `keyper approvals status ID --wait --timeout 300 --json` 等待。用户点专属链接，登录后核对票号、填写角色名、审阅权限并输入密码批准。Agent 在 `approved` 结果中读取 `createdRole`。超时沿用原票号，拒绝或过期则停止。

链接有效期为 15 分钟。登录并打开链接前，票号仅保存在管理页进程内，重启会使链接失效。打开后同一票号进入加密审批队列。首次批准会启用访问控制。若保留「新增密钥 → 需要审批」，缺省角色与首个角色均可发起新增申请，每次需你输入密码。改为「不允许」即可保持关闭。已配置的缺省权限不会被调高。启用时，其他待处理操作和策略批准会失效。缺省角色显式配置 `role.add: deny` 或使用旧版 `users` 配置时不支持此入口。未配置该权限时可由主人通过专属链接创建，角色委派仍须显式设为 `ask`。建立链接不会授权 Agent 使用缺省角色执行业务操作。

### 初始化和录入凭据

Agent 先执行 `keyper doctor --json`。本机尚未初始化时执行 `keyper init --prompt --json`，等待用户在系统安全窗口设置并确认密码。该命令不会读取终端输入。取消即停止。仅在没有安全窗口时，由所有者在私人终端执行 `keyper init`。

Agent 查过已有动作和凭据后，执行 `keyper --role codex credential setup openrouter --fields token --json`，再执行 `keyper --role codex approvals status ID --wait --timeout 300 --json`。角色、凭据名和字段名按需替换，字段默认 `token`，最多 16 个且不可重复。只有已登录的所有者能填写并保存托管凭据。`key.add` 为「不允许」时无法申请，「需要审批」时必须重新验密，即使是「无需审批」也必须由所有者录入。保存时复核票据，禁止覆盖已有凭据。票据不包含密钥值。

角色和凭据窗口由本机管理页提供。命令返回票号和可用的 `reviewUrl`。`opened: true` 表示已调用桌面启动器。SSH、无桌面、`--terminal`、`--no-open` 或远程套接字调用时不自动打开浏览器，需要时在服务所在机器打开链接。关闭窗口会保留申请，15 分钟有效期内可用原票号继续查询，避免重复提交。

## 在命令行设置权限

在私人终端检查[示例文件](../examples/access.yaml)，再执行以下命令。已用面板配置时跳过 `access apply`，避免覆盖现有设置。

```sh
keyper access apply examples/access.yaml
keyper access show
keyper --role codex permissions --json
keyper --role codex permissions key.use --json
```

[示例配置](../examples/access.yaml)有两个顶层字段，`default` 定义缺省角色，`roles` 定义具名角色。权限仅供应用配置的本机账号使用，角色无法取得 `key.read` 或审批人身份。

**旧版兼容**。已配置 `users` 的保险箱在替换配置前保留原有的账号权限上限与审批人设置。管理页以本机账号的实际权限为缺省上限，收紧超限角色。原配置若要求 `require_role`，预填的缺省权限全部为拒绝。核对并保存后转换为新格式，其他账号和审批人将被移除。需要跨账号访问时请继续使用 `users` 格式，不能与 `default` 混用。

| 权限 | CLI | 范围 |
| --- | --- | --- |
| `role.add` | `role request` | 申请由所有者审核创建角色 |
| `action.add` | `action request FILE` | 仅申请新动作，不能覆盖同名内容 |
| `action.delete`、`action.disable` | `action delete NAME`、`action disable NAME` | 删除动作或撤销批准 |
| `key.use` | `run NAME` | 通过已批准的动作使用密钥 |
| `key.add`、`key.update` | `add NAME`、`update NAME` | 新增、覆盖自动凭据，密钥由人在隐藏输入提示中录入 |
| `key.delete`、`key.enable`、`key.disable` | `delete NAME`、`enable NAME`、`disable NAME` | 管理自动凭据 |
| `key.read` | `permissions key.read` | 委托调用始终拒绝，不能在配置中授予 |

**授权范围是整个保险箱。** 已分配账号可以查看凭据元数据和动作定义。不同业务需要不同密钥范围时，请分开保险箱。授予覆盖或删除前请考虑对其他调用者的影响。

| 权限 | 配置值 | 生效方式 |
| --- | --- | --- |
| 不允许 | `deny` | 角色不能发起此操作。 |
| 需要审批 | `ask` | 每次由所有者输入保险箱密码，批准仅对本次有效。 |
| 免密审批 | `ask_no_password` | 每次仍需人工确认，无需再次输入密码，批准仅对本次有效。 |
| 无需审批 | `allow` | 角色可以直接发起操作，仍需通过动作和凭据校验。 |

已有的 `ask` 现在要求逐次验密。想保留点击一次确认的体验，请改选「免密审批」。首次登录、解锁保险箱和录入新密钥值仍需单独完成。

- `action.add: allow` 允许新动作在命中[目标策略](actions.zh-CN.md#申请与策略)时立即生效。未命中仍需人工批准。两种审批模式即使命中也必须人工复核。所有 Python 和本地程序的源码授权始终由人确认，明文 Python 还需单独同意。
- 批准 `action.add` 只授权这一版动作。将 `key.use` 设为任一审批模式后，每次执行都要申请，包括已批准的动作。`allow` 也会校验动作授权、凭据状态与指纹。
- 所有者可在私人终端通过 `keyper audit list --owner` 查看审计、`keyper update NAME --owner` 维护凭据或 `keyper action disable NAME --owner` 撤销动作。必须输入保险箱口令，不能与角色或跨账号连接混用。手动凭据仅可在登录后的管理页查看。导入、策略及权限管理保留所有者认证。`keyper access reset` 恢复原有流程。未配置时保留原有策略、人工审核和已批准动作的运行方式。
- 配置启用后需系统密钥库可用或服务处于解锁状态。锁定时的匿名收件箱无法确认身份，因此关闭。未配置权限时仍可离线加密排队，解锁后由人审核。

## 申请、等待与恢复

```sh
keyper --role codex action request providers/github.yaml --wait --timeout 300
keyper --role codex run github.example --wait --timeout 300
```

申请先写入待定票据。保险箱能读取审阅信息时，需要人工确认的内置 HTTPS 动作会立即在所有者桌面弹窗。用钥需要审批的 HTTPS 动作每次运行也会弹窗。系统密钥库可用时，单条命令就能完成，**无需启动 watch**。通过已解锁的本地服务调用时，弹窗出现在服务所在的桌面，调用方不能代为点击或回传审批决定。配置 access 后只有 `ask` 和 `ask_no_password` 在提交时自动弹窗。`allow` 下未命中策略的新动作仍须另行人工审核。

确认按钮区分「批准后续调用」与「仅批准本次」。摘要显示请求角色、动作、凭据、描述和 HTTPS 请求。请求方法（默认 GET）和目标主机由动作固定。新增动作时显示路径模板，单次用钥时显示代入公开参数并转义后的路径。预览不展开查询参数和请求头。批准前请点「查看详情」，核对具体路径、公开参数、指纹、票号与完整源码。展开和收起不会更换票据或重置倒计时。Linux 使用 Zenity 时会在同一时限内切换视图。源码和公开参数中不能包含密钥。选择批准后，`ask` 会单独打开安全密码框，取消后票据仍待审批。`ask_no_password` 无需这一步。

- **批准** 记为人工批准。动作申请返回 `approved`，用钥申请获批后立即继续执行且只消费一次。动作或凭据版本变化会使审批失效。接受弹窗批准前，CLI 也会重新检查提交的文件和独立脚本。
- **拒绝** 返回拒绝错误，票据记为 `rejected`。
- **稍后**、关闭或超时返回 `pending` 和票号。窗口最多等待两分钟，也受指定超时和票据有效期限制。已有弹窗结果时直接返回。

请求角色按「系统账号.模型角色」显示，例如 `hyxia.codex`。该写法只用于展示，不影响权限。展开「查看详情」可分别核对账号、角色和系统用户编号（macOS 和 Linux 为 UID，Windows 为 SID）。账号名无法解析时，请先核对编号。模型角色是公开标签。

没有弹窗时，`action request` 和 `run` 默认立即返回待定票据，加 `--wait` 默认等待 300 秒。超时不会取消申请。票据自提交起 15 分钟有效，最多保留 256 张有效期内的票据。面板列表和审核弹窗逐秒倒计时，最后一分钟高亮，到期后自动移除审批按钮。「已过期」独立保留最近 128 条过期记录。已批准但未消费的单次用钥票据也会过期。申请方可用 `approvals status ID` 查看 `expired` 状态，重新提交取得新票。锁定时匿名加密收件没有实名票据，解锁后进入所有者草稿。

### 语言

原生窗口跟随显示它的进程所在系统的语言。通过本地服务调用时，弹窗由所有者的服务显示，即使申请人来自其他账号也一样。启动服务前可设置 `KEYPER_LANG` 指定语言。可选 `zh`、`en`、`ja`、`ko`、`es`、`fr`。地区变体按语言匹配，未匹配时回退到英语。管理页会在当前浏览器记住手动选择。选择「跟随系统」后，管理页恢复跟随浏览器语言。

### 桌面与终端输入

macOS 和 Windows 上，`keyper init` 在同一个安全窗口输入并确认主口令。管理命令需要口令或录入凭据时，单独打开隐藏输入窗口。回车提交，Esc 或取消会终止本次输入。Linux 安装 Zenity 后支持两次隐藏输入完成初始化，也支持 HTTPS 审批弹窗。其他 Linux 命令行输入仍使用私人终端。

使用 `--terminal` 强制走终端。SSH、无桌面会话、Windows 服务和 Server Core 也跳过弹窗。原生输入不可用时自动回退到交互终端隐藏输入，不能通过管道传口令。以 `--terminal` 启动的服务也不会弹窗。`--json` 只控制输出格式。即使重定向标准输出，安全输入和审批弹窗也照常工作。需要 JSON 输出且不弹窗时，使用 `--json --terminal`。此时需要口令的命令仍须在交互终端中执行。

<a id="windows-dialogs"></a>

**Windows 弹窗诊断**　请在发起命令的同一会话运行 `keyper doctor --json`。`windows_dialog` 只检查本地 CLI。如果由服务处理审批，还要核对服务所在的会话和启动参数。

- `ready` 表示能访问交互桌面，PowerShell 已成功创建隐藏输入框。诊断不会显示窗口。是否弹出审批框仍取决于申请类型和权限。
- `ssh`、`terminal`、`session_zero`、`no_desktop_edition` 或 `no_input_desktop` 表示当前会话跳过弹窗。请在已登录且已解锁的桌面执行，省略 `--terminal`。
- `powershell_missing` 或 `dialog_helper_failed` 表示 Windows PowerShell 或 WinForms 弹窗程序不可用。请检查本机应用运行限制。
- `session_check_failed`、`installation_check_failed` 或 `desktop_check_failed` 表示无法验证会话、Windows 版本类型或系统桌面接口。

```sh
keyper --role codex approvals status ID --json
keyper --role codex run github.example --ticket ID --json
```

等待中的用钥请求获批后会自动继续。未等待时，使用相同账号、角色、动作和公开输入，带 `--ticket ID` 继续执行。票据绑定动作快照与凭据版本，在实际执行前一次性消费。调用失败也不能重用。修改类请求获批时已由审批端执行，不要重复提交删除或覆盖命令。

### 重新弹窗与无桌面 Linux

Agent 可用原账号和角色运行 `keyper --role codex approve ID --json`，重新打开待审内置 HTTPS 票据。窗口中的批准、拒绝、稍后与首次提交时相同。此命令只等当前弹窗的结果，不接受 `--wait`，不会执行动作、消费用钥票据或重置有效期。用户已选「稍后」时，除非用户要求，否则不要再次弹窗。

Agent 保持原有申请流程，在所有平台都用原角色执行 `keyper --role codex approve ID --json`。Linux 的图形确认框需要 `DISPLAY` 或 `WAYLAND_DISPLAY` 和 `/usr/bin/zenity`。没有可用窗口、SSH、指定 `--terminal` 或弹窗程序无法启动时，CLI 会立即提示需要机器主人进行二次确认。普通输出直接显示提示和命令，JSON 返回以下字段。

| 字段 | 内置 HTTPS 示例 |
| --- | --- |
| `status` | `pending` |
| `next` | `owner_confirmation` |
| `ticket` | `a1b2c3d4e5f60718293a4b5c` |
| `message` | 需要机器主人在私人终端确认的本地化提示 |
| `ownerCommand` | `keyper approvals approve a1b2c3d4e5f60718293a4b5c --terminal` |

Agent 只能把命令转告机器主人。主人在使用同一保险箱的私人终端执行 `approvals approve`，验证身份并审阅请求。该命令不带 Agent 角色，`--terminal` 可确保在终端中确认。若为显式注入明文的 Python 请求，`next` 为 `owner_plaintext_confirmation`，命令包含 `--allow-plaintext`。请先审查源码，并仅在同意脚本读取明文时使用。已显示弹窗后选择「稍后」、关闭或超时不会触发终端提示。

## 在另一个终端审批

在私人终端中，所有者可逐票核对变更、源码和公开参数。`ask` 每次批准都验证保险箱密码。对于 `ask_no_password`，系统密钥库已解锁时，符合条件的 HTTPS 票据可直接在所有者桌面确认。单次终端命令仍需验证所有者身份，防止程序模拟终端自行批准。可使用 `approvals watch` 登录一次，随后逐票免密确认。

```sh
keyper approvals list
keyper approvals show ID
keyper approvals approve ID
keyper approvals reject ID
```

可选的 `keyper approvals watch` 用于前台终端审核，本地跟随数据库变更，跨账号连接只在保险箱修订号变化时刷新队列，Ctrl+C 退出。所有者要补审时，运行一次 `keyper approvals watch --popup` 即可。它只处理当前可弹窗的 HTTPS 票据，跳过正在弹窗的票据，处理完就退出。委派审批人仅通过终端显式审核。

面板「待审批动作」展示待审批票据和到期时间。所有者可批准内置 HTTPS 动作申请、单次 HTTPS 用钥和管理变更，也可拒绝申请。修改类请求批准时立即生效。Python 和本地命令仍须在终端逐字确认动作名，带 `inject` 的 Python 还需使用 `keyper approvals approve ID --allow-plaintext`。人工保存的草稿在「操作」中审核。

### 委托另一系统账号

以下示例假设 Unix 主机存在 `builder` 和 `root`，由后者审核前者的请求。Keyper 不会自动授予 root 审批权，有主机管理权限的人仍能控制机器。委托审批人只能批准不要求所有者密码的票据，不能代批 `ask`。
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

应用配置后，所有者运行 `keyper unlock --socket /run/keyper/service.sock`。选择一个已存在、仅服务所有者可写、调用者可遍历的可信目录。禁止共享保险箱目录和会话文件。Windows 两侧的 `--socket` 都改用专属管道名，例如 `team`。只连接可信所有者启动的服务。

```sh
# builder
keyper --socket /run/keyper/service.sock --role codex permissions --json
# root 在另一终端
keyper --socket /run/keyper/service.sock approvals list
keyper --socket /run/keyper/service.sock approvals approve ID
```

服务从系统获取连接方的 UID 或 SID。委托审批仅允许明确授权的系统账号，不能携带角色，也不能审核同一系统账号提交的申请。当前本机账号已被配置为审批人时，可用 `approvals list --reviewer` 或 `approvals watch --reviewer`。所有者仍可用口令独立人工审批。审批人有权批准以服务账号执行的代码，只授权给可信人员，不要让 Agent 运行在审批人账号下。
