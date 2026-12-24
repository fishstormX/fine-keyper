<p align="center">
  <img src="native/pip.svg" width="172" height="172" alt="Fine Keyper 的猫头鹰 Pip 守护着一把金钥匙">
</p>

<h1 align="center">Fine Keyper</h1>

<p align="center">
  <a href="https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-5162cc"></a>
  <img alt="Node.js 22.13+" src="https://img.shields.io/badge/Node.js-22.13%2B-43853d">
  <img alt="macOS / Windows / Linux" src="https://img.shields.io/badge/macOS_·_Windows_·_Linux-252a3a">
  <a href="skills/fine-keyper/SKILL.md"><img alt="Agent Skills" src="https://img.shields.io/badge/Agent_Skills-fine--keyper-6451ce"></a>
</p>

<p align="center"><strong>让 Agent 用上密钥，让密钥远离对话。</strong></p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong><br>
  <a href="docs/actions.zh-CN.md">操作示例</a> · <a href="docs/agents.md">Agent 使用指南</a> · <a href="SECURITY.md">安全边界</a>
</p>

Fine Keyper 是面向开发者、脚本和 AI Agent 的本地密钥保险箱。你定义并批准一个操作，例如查询当前 GitHub 账号。Agent 按名称调用，只需拿到账号和编号。

> [!IMPORTANT]
> **自动模式让密钥明文留在 Agent 的对话之外。** 相比把密钥放进环境变量，或让 Agent 自行解密配置文件，由 Keyper 代发请求或签名，可以省去 Agent 读取和传递明文的步骤，降低密钥通过提示词、聊天记录或模型服务泄露的风险。
>
> **输出拦截只能尽力降低泄露风险。** 当 Keyper 在动作结果中检测到密钥明文或其 Base64、十六进制等常见编码时，会拦截整份结果。能接触明文的恶意脚本仍可变换密钥来绕过检测，或通过网络直接外传。授予明文访问权限前，请先审查脚本。
>
> **请保护运行 Keyper 的主机。** 有足够系统权限的人仍可能从进程内存或系统密钥库取得密钥。接收认证信息的服务和你明确授权的外部程序也可能接触明文。请只批准可信的脚本、程序和服务，并限制返回字段。详见[安全边界](SECURITY.md)。

```console
$ keyper run github.example --json
{"id":12345,"login":"octocat"}
```

## 功能

- **两种密钥模式**。手动模式可取回，自动模式只能通过批准的操作使用。支持一组多个字段、分组、标签、搜索、覆盖和停用。
- **执行前审核**。模板定义目标、请求方法和认证方式。修改动作或覆盖凭据后，原授权失效。
- **六套起步模板**。提供 GitHub、GitLab、OpenAI、HMAC、Python 和固定程序示例，支持请求头、查询参数、表单和 JSON 模板。
- **本地管理页面**。支持六种语言和深浅色主题，可以管理凭据、审核动作、查看使用记录，无须注册。
- **Agent Skill**。向八种 Agent 分发统一的使用说明，也可以单独使用 CLI。
- **无人值守**。支持系统密钥库自动用钥，系统安全存储不可用时回退到密码解锁。

## 快速开始

需要 **Node.js 22.13 或更高版本和 npm**。安装包包含管理页、原生弹窗资源和 Agent Skill。只有 Python 动作需要 Python 3。

### 1. 用 npm 安装

从通过测试的 GitHub Actions 运行中下载 `fine-keyper-npm` 构件并解压。在包含安装包的目录中执行以下命令。三个桌面平台使用同一份安装包。

```sh
npm install -g ./fine-keyper-0.2.0-dev.tgz
keyper version
```

也可以下载仓库源码并解压，在根目录运行 `npm ci` 和 `npm pack`，再执行上面的安装命令。开发时可以直接运行 `node dist/cli.js --help`。包提供 `keyper` 和 `fkeyper` 两个命令。若全局命令名冲突，请使用本地安装和 `npm exec -- fkeyper`。

> [!IMPORTANT]
> TypeScript 版使用独立的 `~/.fine-keyper/keyper-v2.db`。不会读取、迁移或删除旧版 `vault.db`。请保留原有备份，在新版重新初始化并录入凭据。

### 2. 创建并打开保险箱

```sh
keyper init
keyper ui
```

命令行和原生弹窗默认跟随系统语言。管理页默认跟随浏览器语言，可点击右上角的地球图标切换，选择「跟随系统」即可恢复自动选择。支持简体中文、英语、日语、韩语、西班牙语和法语。可用 `KEYPER_LANG`（`zh`、`en`、`ja`、`ko`、`es`、`fr`）指定命令行和原生弹窗的语言。

macOS 和 Windows 默认在同一个安全窗口设置并确认口令。加 `--terminal` 可使用终端隐藏输入。Linux 桌面可使用 Zenity。SSH 和无桌面会话使用终端隐藏输入。

Windows 没有弹窗时，在同一个会话中执行 `keyper doctor --json`，查看 `windows_dialog`。该检查会检测当前桌面并尝试创建密码框，不显示窗口。详见 [Windows 弹窗诊断](docs/access.zh-CN.md#windows-dialogs)。

使用至少 12 个字符的独立密码，请自行妥善保存，无法重置。图形桌面下，`keyper ui` 和 `keyper ui start` 均会自动打开[本机管理面板](http://127.0.0.1:17861)。用 `--no-open` 跳过浏览器，用 `--port 17862` 指定其他端口。SSH 或无桌面时只打印地址。前台模式需要保持终端运行。若不使用系统密钥库，首次初始化改用 `keyper init --manual`。

如果希望关掉终端后继续使用管理面板，可以把前台启动的 `keyper ui` 换成以下命令。

```sh
keyper ui start    # 后台启动并打印本机地址
keyper ui status   # 再次查看地址和进程号
keyper ui stop     # 关闭面板和它开启的跨账号连接
```

相同套接字配置下重复启动会返回已有地址。三条命令都支持 `--json`。需要[跨账号访问](docs/access.zh-CN.md)时使用 `keyper ui start --socket PATH`。停止面板会结束网页登录会话。要同时暂停系统密钥库自动用钥，请先执行 `keyper lock`。如果有请求正在处理，请等它完成后再停止。通过 `keyper unlock` 或旧版程序启动的服务仍需在原终端关闭。

**模板**支持新建、编辑和删除自定义模板，也能修改内置示例并随时恢复。可以导入或粘贴 YAML，按需附加 Python 文件。只填写凭据引用。修改内容在当前保险箱中加密保存，遵循面板密码验证设置。CLI 内置示例保持原样。

点击**使用模板**，内容和说明会复制到独立的动作草稿。**操作**卡片展示用途、目标、凭据和输入参数。可在编辑器填写说明，对应 YAML 的 `description` 字段。保存前请核对 YAML 里的动作名，覆盖同名动作会撤销原批准。单独编辑模板不会影响已有动作和审批。

**待审批动作**集中展示动作申请、单次用钥和凭据变更的票据。列表和审核弹窗逐秒显示剩余时间，最后一分钟高亮提醒。「已过期」保留最近 128 条过期记录。如需继续，请重新申请。

**设置 → 管理页每次修改都验证密码** 默认关闭。同一浏览器登录最长有效 **24 小时**，刷新或另开标签页可继续使用。锁定、重新登录或重启服务会使原会话失效。验证关闭时，能使用此浏览器的人可以直接修改权限和查看手动凭据。离开设备前请锁定保险箱。开启后，写入、运行动作和查看手动凭据均需验证保险箱密码。批准票据时优先遵循角色指定的审批方式。切换此设置始终需要密码。命令行单独验证。自动凭据始终不能直接提取。

![使用虚构数据的本地凭据管理页](docs/images/credentials.png)

### 3. 运行第一个操作

打开第二个终端，创建一组名为 `github` 的自动凭据。若从压缩包安装，可在管理页使用内置模板，或先将 `keyper provider show github` 的输出保存到本地 `providers/github.yaml`。仅在隐藏输入提示出现后录入权限受限的 GitHub Token。示例访问 `GET https://api.github.com/user`，只返回账号和编号。

```sh
keyper add github --mode managed --fields token --group work
keyper action import providers/github.yaml
keyper action test github.example
keyper action approve github.example
keyper run github.example --json
```

也可以把上面的三条 `action` 命令合成 `keyper action import providers/github.yaml --approve`。输入一次口令，核对完整快照后回车或输入 **y**。单独执行 `test` 只检查绑定，不发送请求。固定程序和所有 Python 都需在私人终端逐字输入动作名，带 `inject` 的 Python 还需 `--allow-plaintext`。

也可以登录面板，在「操作 → 新建操作」导入 YAML，然后在已保存的草稿上点击「审核」批准这个 HTTPS 动作。

### 4. 安装 Agent Skill

```sh
keyper skill install --all
keyper skill status
keyper roles --json
```

**让 Agent 发起首次设置。** 例如告诉它「帮我接入 OpenRouter」。Agent 先执行 `keyper doctor --json`，跳过已经完成的步骤。

| Agent 发起 | 你在本机填写和确认 | Agent 收到 |
| --- | --- | --- |
| 未初始化时执行 `keyper init --prompt --json` | 在系统安全窗口设置并确认密码 | 初始化结果 |
| 尚未分配角色时执行 `keyper role setup --json` | 在本机表单登录、命名角色并确认权限 | 票据中的 `createdRole` |
| 缺少凭据且有权限时执行 `keyper --role codex credential setup openrouter --fields token --json` | 在本机表单的隐藏输入框填写并保存 API Key | 凭据名和处理状态 |

Agent 按票号等待，收到结果后使用实际分配的角色继续。桌面环境会自动打开对应表单，未弹出时可在服务所在机器打开返回的 `reviewUrl`。不要在聊天里发送密码或密钥。[权限与无窗口处理](docs/access.zh-CN.md)

**优先使用具名角色。** 已指定角色时沿用该角色。未指定时，Agent 先运行 `keyper roles --json`，查看当前系统账号可用的角色及实际权限，选择与自身和任务明确匹配的角色。多个角色都合适时请用户选择，未分配且没有合适角色时，Agent 直接发起带票号的角色创建流程。**只有用户明确同意本次使用缺省角色，Agent 才能省略 `--role` 执行业务操作。** 未指定、查询失败、列表为空或权限不足都不代表同意。

例如，告诉 Codex「以 `codex` 角色使用 Fine Keyper」。Agent 先说明角色并运行 `keyper --role codex permissions --json` 核对权限。

Skill 自身不包含凭据。详见 [Agent 使用指南](docs/agents.md)。

## 让 Agent 自助申请

默认没有规则，所有新申请都等待人工审核。下面是独立于快速上手的示例，假设已创建 `github` 凭据，尚未导入同名动作。所有者在私人终端设置规则，Agent 只需提交申请。

```sh
keyper policy add github-user --credential github --host api.github.com --method GET --path /user
```

假设用户已分配 `codex` 角色，且允许提交动作申请。

```sh
keyper --role codex action request providers/github.yaml --json
```

### Agent 发起审批后，你会看到什么？

需要人工审核的内置 HTTPS 请求通常在提交或运行时就会弹窗。若已有待审票据，Agent 也可以用原角色执行 `keyper --role codex approve ID --json`，请你审阅同一张票据。无需启动监听程序。

**有图形桌面时**，Agent 的命令会等待你的决定。确认框出现在运行 Keyper 的电脑上。通过本地服务调用时，窗口出现在服务所在的桌面。你可以核对请求角色、动作、凭据名、描述、请求方法和目标地址，展开「查看详情」检查参数、指纹和源码。

| 你的选择 | 接下来会发生什么 |
| --- | --- |
| 批准后续调用 | 授权当前版本的动作。此时不会发送请求，实际运行仍按「使用密钥」权限处理。 |
| 仅批准本次 | 允许这次用钥。原来的 `run` 若还在等待，会自动继续一次。 |
| 拒绝 | 票据标记为 `rejected`，Agent 收到拒绝错误。 |
| 稍后、关闭或超时 | 票据保留为 `pending`，可在到期前处理。弹窗最多等待 2 分钟。 |

「需要审批」在你点击批准后另开安全窗口验证保险箱密码。「免密审批」只需点击确认。**单独的 `approve ID` 不执行动作。** 如果原来的 `run` 已返回，Agent 需要用原角色、原参数和 `--ticket ID` 继续已批准的单次用钥请求。

### Linux 没有图形桌面时怎么审批？

**第一步由 Agent 发起，所有平台的命令相同。** 申请和取票流程不变。下面用一个示例票号演示，Agent 用原角色请求审批。

```sh
keyper --role codex approve a1b2c3d4e5f60718293a4b5c --json
```

有可用桌面时，Keyper 会弹出确认框。无桌面、通过 SSH 调用或 Linux 缺少 Zenity 时，Keyper 会提示「申请仍待审批。请机器主人在自己的私人终端运行以下命令，核对申请并进行二次确认。Agent 不得代为执行。」使用 `--json` 时，`status` 仍为 `pending`，`message` 给出提示，`ownerCommand` 包含已填好票号的完整命令。

**第二步由机器主人确认。** Agent 把命令转告你。请在能访问同一保险箱的私人终端中执行返回的命令，按提示验证身份，核对内容后再决定。两步使用同一张票据。

```sh
keyper approvals approve a1b2c3d4e5f60718293a4b5c --terminal
```

不知道票号时可用 `keyper approvals list` 查询。如需拒绝，改用 `keyper approvals reject ID`。票据自提交起 **15 分钟**有效。原始 `action request` 或 `run` 可加 `--wait --timeout 300` 等待 5 分钟，等待超时不会取消票据。Python、本地命令及明文注入始终需要人工在终端确认。[查看审批和恢复步骤](docs/access.zh-CN.md#申请等待与恢复)

## 系统用户、模型角色与逐次审批

**申请创建角色**默认不允许。缺省角色和申请方的 `role.add` 都设为「需要审批」后，Agent 可运行 `keyper --role codex role request --json`，将 `reviewUrl` 交给你。打开链接，填写角色名，按需收紧权限，输入保险箱密码并批准。Agent 使用原身份运行 `keyper --role codex approvals status ID --json`，从 `createdRole` 取得新角色名。

**还没有角色时**，本机 Agent 执行 `keyper role setup --json`，把返回的 `reviewUrl` 和票号发给你。在自动打开的表单中填写角色名、核对权限并输入密码确认。Agent 通过 `keyper approvals status ID --wait --timeout 300 --json` 等待并从 `createdRole` 取得角色名，无需你再发一遍。

你可以告诉 Codex「用 Fine Keyper 的 `codex` 角色执行」。打开 **设置 → 权限与审批**，配置「缺省角色」，再点 **+** 新增 `codex`，逐项选择「不允许」「需要审批」（逐次验密）「免密审批」（逐次确认）「无需审批」。新角色初始复制缺省权限。缺省角色也是所有具名角色的逐项上限，已有角色同样受限。下调上限会收紧超限权限，再上调不会自动恢复。保存时需逐项核对高亮的扩权内容，并勾选确认。未知角色和未配置的操作一律拒绝。角色名是公开的，同一本机账号下的程序都能选择任一角色。

核对变更后保存。转换旧配置会移除其他系统账号和审批人。保存或重置权限会清除未完成的票据并撤销策略自动批准。也可在私人终端应用[配置文件](examples/access.yaml)。如果已在管理页完成配置，无需再运行下面的命令。

```sh
keyper access apply examples/access.yaml
```

用户分配 `codex` 角色后，Agent 先检查权限，再按用户要求运行已批准的动作。

```sh
keyper --role codex permissions key.use --json
keyper --role codex run github.example --wait --timeout 300
```

示例中的缺省角色每次用钥需确认，`codex` 角色新增动作需验密批准（`ask`），每次用钥需免密确认（`ask_no_password`），禁止删除密钥。内置 HTTPS 动作在两种审批模式下会直接在所有者桌面弹出确认框，无需启动监听。先核对批准范围是单次请求还是后续调用。点「查看详情」可检查参数、指纹、票号和源码，选「稍后」保留待定票据。`--json` 只控制输出格式。需要 JSON 输出且不弹窗时，使用 `--json --terminal`。需要补审时，所有者运行一次 `keyper approvals watch --popup` 即可。新动作仍受目标策略和代码审核限制。详见[权限配置与跨账号审批](docs/access.zh-CN.md)。

## Python 动态扩展

用 YAML 描述动作，用单独的 `.py` 文件编写代码。在 **操作 → 新建操作** 中导入含 `type: python`、不含 `script` 的 YAML，点「添加 Python 脚本」选择文件或粘贴代码。命令行可用 `--script` 导入同一对文件。两种方式都保存完整源码供审核。

**默认模式**下，Python 可以动态构造嵌套对象和数组，例如聊天请求的 `messages`。脚本通过内置的 `client.request` 调用已批准的 HTTPS 模板，由 Keyper 填入凭据、发送请求并筛选响应。无需用 pip 安装依赖。

**受信脚本**可通过 `inject: [key]` 声明需要的字段。用户单独批准明文访问后，Keyper 通过 `main` 的 `secrets` 字典参数传入指定字段。脚本能保存这些值或将它们发送到任意地址，普通模型调用建议使用默认模式。

安装 Python 3 后，可以复用快速开始中创建的 `github` 凭据。在仓库根目录打开私人终端，导入并审核第一个脚本。

```sh
keyper action import examples/python/github-repos.yaml --script examples/python/github-repos.py
keyper action test github.repos
keyper action approve github.repos
keyper run github.repos --input limit=5 --json
```

| 示例 | 功能 | 文件 |
| --- | --- | --- |
| `model.chat` | 动态构建消息数组，发送非流式聊天请求。使用前请设置服务地址和模型名 | [Python](examples/python/chat.py) · [YAML](examples/python/chat.yaml) |
| `local.sign` | 使用独立测试密钥演示明文参数注入和本地签名 | [Python](examples/python/trusted-sign.py) · [YAML](examples/python/trusted-sign.yaml) |
| `github.repos` | 按最近推送时间分页查询自己的公开仓库，跳过已归档项目 | [Python](examples/python/github-repos.py) · [YAML](examples/python/github-repos.yaml) |
| `gitlab.review` | 按项目汇总非草稿合并请求编号和草稿数量 | [Python](examples/python/gitlab-review.py) · [YAML](examples/python/gitlab-review.yaml) |
| `hooks.notify` | 本地计算 HMAC-SHA256 签名并发送构建通知，批准前需替换示例地址 | [Python](examples/python/signed-event.py) · [YAML](examples/python/signed-event.yaml) |

导入时会保存一份**脚本快照**。修改本地文件后，需要重新导入并批准才会生效。Python 使用当前系统账户的权限运行，批准前请审查完整代码。参数、执行限制和签名约定见 [Python 操作指南](docs/actions.zh-CN.md#python)。

## 常用命令

| 用途 | 命令 |
| --- | --- |
| 检查安装和本地服务 | `keyper doctor --json` |
| 新建手动凭据 | `keyper add personal --mode manual` |
| 查看手动凭据 | 登录 `keyper ui`，在凭据页点击查看。命令行不再提供明文提取。 |
| 覆盖所有字段并撤销关联批准 | `keyper update github` |
| 查看凭据元数据或分组 | `keyper list` · `keyper group list` |
| 暂停或删除凭据 | `keyper disable github` · `keyper delete github` |
| 从模板创建新操作 | `keyper action create work.profile --template github --credential github` |
| 列出模板 | `keyper provider list` |
| 近期记录 | `keyper audit list` |
| 锁定，暂停新操作 | `keyper lock` |
| 未启动管理页面时前台解锁 | `keyper unlock` |

## 安全边界

数据默认保存在 `~/.fine-keyper`，可以用 `KEYPER_HOME` 指定独立目录。随机密钥保护本地数据，手动凭据另有独立的加密密钥。系统密钥库只保存自动用钥所需的密钥。系统账号已登录且安全存储可用时可以无人值守；重启未登录、无桌面会话或密钥库锁定时可能仍需人工解锁。

同一操作系统账户下的程序可能访问本地服务或系统密钥库。Python 使用当前用户权限运行，固定程序可获明文。请审核整个脚本、目标地址、可执行文件及其依赖。不要把真实凭据写入 YAML、脚本、描述、命令行或聊天。禁止回显和结果筛选不能替代对上游服务的信任，锁定不会取消已经开始的请求。

更多示例见[操作指南](docs/actions.zh-CN.md)。开发步骤见 [CONTRIBUTING.md](CONTRIBUTING.md)。使用 [MIT 许可证](LICENSE)。
