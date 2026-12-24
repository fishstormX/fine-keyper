# 操作与脚本指南

[English](actions.md) · [全部模板](../providers)

YAML 能被本机调用者查看，只写字段引用。以 GitLab 查询为例，在仓库根目录运行以下命令，按提示录入密钥和密码。

```sh
keyper add gitlab --fields token --group work
keyper action import providers/gitlab.yaml
keyper action test gitlab.example
keyper action approve gitlab.example
keyper run gitlab.example --input project=123 --json
```

- 可选字段 `description` 是公开的用途说明，显示在操作卡片和 `keyper action list --json` 中。使用模板创建草稿时会复制说明。修改说明也会改变动作快照，保存后需重新审批。审核时请核对实际目标和参数。
- `action create NAME --template gitlab --credential gitlab` 打开编辑器。`action edit NAME` 修改草稿，`action export NAME` 打印 YAML，`action disable NAME` 撤销批准，`action delete NAME` 删除。导入会覆盖同名草稿，保存后需重新审核。
- 只支持固定 HTTPS 目标，不跟随重定向。GET、POST、PUT、PATCH、DELETE 均可。路径参数限单段，查询参数放入 `query`。多个普通参数重复传入 `--input 名称=值`。
- `headers`、`query`、`form` 使用字符串映射。`form` 与 `json` 二选一。JSON 请求体支持嵌套对象、数组、数字、布尔值和空值。需要保留为字符串的值请加引号。Basic Auth 可用 `basic: ["{{secret.username}}", "{{secret.password}}"]`，建凭据时使用 `--fields username,password`。
- [HMAC 示例](../providers/hmac.yaml) 使用占位域名，使用前请替换。`message` 指定实际签名的 UTF-8 文本；算法可选 sha256 或 sha512，编码为 hex 或 base64，使用 `{{signature}}` 引用结果。云厂商特定签名流程需要额外适配。
- `output` 筛选 JSON 对象或对象数组的顶层字段。仅对可信响应省略。请求超时 25 秒，结果上限 2 MiB，上游错误不返回响应正文。

## 申请与策略

**人工批准**。用 `keyper action import providers/gitlab.yaml --approve` 一次输入口令、一次确认。可加 `--script FILE.py` 合并独立脚本。不加 `--approve` 则只保存草稿。一步式导入校验启用的自动凭据、引用字段和指纹，确认后同时保存快照与批准。失败或取消保留原状态。修改外部文件后需要重新导入。普通 HTTP 按回车或 y。固定程序和所有 Python 都需在终端逐字输入动作名。带 `inject` 的 Python 还需 `--allow-plaintext`。票据审批详见[桌面确认与终端回退](access.zh-CN.md#申请等待与恢复)。

**所有者配置策略**。在私人终端验证口令并输入规则名确认。建议指定精确路径。以下示例只允许 GitLab 项目 123。把模板复制成 `mrs.yaml`，将路径里的 `{{input.project}}` 换成 `123`，并使用未占用的动作名。

```sh
keyper policy add gitlab-read --credential gitlab --host gitlab.com --method GET --path /api/v4/projects/123/merge_requests --header PRIVATE-TOKEN
keyper policy list --json
```

**Agent 提交**。执行 `keyper action request mrs.yaml --json`。退出码为零只表示提交成功。`status` 为 `approved` 才能按用户意图运行，`pending` 时停止。申请不会覆盖同名内容。重复提交相同内容返回当前状态。策略只判断新申请，既有草稿由所有者在「操作 → 审核」或通过 `keyper action approve 名称` 审核。

- 默认没有规则。仅内置 HTTPS 操作可匹配，要求主机（含显式端口）、方法、自动凭据和单个字段完全一致。字段默认 `--field token`。默认 `--header Authorization` 对应 `Bearer {{secret.token}}`。`PRIVATE-TOKEN` 和 `X-API-Key` 只允许字段本身。额外请求头仅允许 Accept、Content-Type、User-Agent。其他位置引用密钥、Basic、签名、Python 和固定程序均需人工审批。
- 省略 `--path` 会授权该主机的**所有路径**。指定时按固定路径匹配，不支持通配符。规则不限制公开查询参数、请求体或返回字段。请使用最小权限凭据，避开会回显认证信息或签发新凭据的接口。
- 未配置[用户权限](access.zh-CN.md)时，锁定后最多加密排队 32 份申请，解锁后人工审核。启用权限后需解锁再申请。已有保险箱升级后先解锁一次来初始化收件箱。延迟处理时遇到同名冲突会记录 `action.request.rejected`。
- 用 `keyper audit list --json` 查看最近 500 条记录。`action.request.pending` 表示待审，`action.approved.manual` 表示人工批准，`action.approved.policy` 表示策略批准，包含规则名、动作名、指纹和 UTC 时间。多条命中时选名称排序第一条。`keyper policy disable gitlab-read` 立即撤销该规则的批准，不会切换到其他规则。停用、替换或删除凭据会撤销相关批准并停用关联规则，重新启用凭据不会恢复旧授权。新规则需另取名称。

## Python

### 用嵌套 JSON 调用聊天模型

只发送一条消息时，直接在 `type: http` 模板里填写下面的请求体即可。

```yaml
json:
  model: replace-with-your-model
  messages:
    - role: user
      content: "{{input.prompt}}"
  stream: false
```

需要动态拼接历史消息时，参考 [chat.py](../examples/python/chat.py) 和 [chat.yaml](../examples/python/chat.yaml)。Python 构建列表并调用 `client.request(messages=messages)`，模板里写 `messages: "{{input.messages}}"`。占位符独占一个 JSON 值时保留原始类型。若需要脚本构造完整请求体，可以写 `json: "{{input.body}}"` 并调用 `client.request(body=payload)`。这会让脚本决定全部请求体字段，建议尽可能在模板中固定模型和其他选项。输入数据中的占位符不会被二次解析。CLI 传入的公开参数仍是字符串。

先修改示例中的服务地址和模型名，选择可信的非流式聊天接口，响应应包含 `choices[0].message.content`。提示词会出现在命令历史里并发给目标服务。已有包含 `key` 字段的 `model` 凭据时跳过第一步。

```sh
keyper add model --mode managed --fields key
keyper action import examples/python/chat.yaml --script examples/python/chat.py
keyper action test model.chat
keyper action approve model.chat
keyper run model.chat --input "prompt=你好" --json
```

### 显式授权脚本接收明文

仅在已审查的脚本必须直接处理密钥时使用。[trusted-sign.yaml](../examples/python/trusted-sign.yaml) 声明 `inject: [key]`，[trusted-sign.py](../examples/python/trusted-sign.py) 使用 `def main(build, *, secrets)` 接收参数，通过 `secrets["key"]` 使用密钥。示例请使用独立测试密钥，普通签名优先使用内置 HMAC 模板。

```sh
keyper add signing --mode managed --fields key
keyper action import examples/python/trusted-sign.yaml --script examples/python/trusted-sign.py
keyper action test local.sign
keyper action approve local.sign --allow-plaintext
keyper run local.sign --input build=17 --json
```

> [!WARNING]
> 一次批准后，脚本每次运行都能收到指定字段的明文。Keyper 通过标准输入传递数据，密钥不会写入源码、命令行参数或环境变量。脚本可以保存明文或发往任意地址。请审查完整代码，在终端使用 `--allow-plaintext` 确认。`inject` 不能和 HTTP 模板或命令字段混用，独立脚本不能调用 `client.request`。不要通过 `--input` 传入 `secrets`。可用 `keyper action disable local.sign` 撤销授权。

**升级注意**。本次内置 SDK 指纹已变更。请使用新二进制重启正在运行的 Keyper 服务，重新批准 Python 操作。旧 HTTP 模板若包含未加引号的 JSON 数字或布尔值，也需要重新核对类型并批准。原先通过 `env` 引用凭据的命令需改用 `stdin`，再重新批准。

### 导入独立脚本

在 `keyper ui` 打开「操作 → 新建操作」，先导入 [chat.yaml](../examples/python/chat.yaml)，再点「添加 Python 脚本」选择 [chat.py](../examples/python/chat.py)。两个输入框可以独立编辑。保存后是草稿，仍需在私人终端审核 Python。打开已有内联脚本时，能安全拆分的配置会自动分栏，其他 YAML 保留原文。

用 UTF-8 保存 `.py` 文件。在 YAML 中以分行缩进格式编写请求模板，指定 `type: python`，省略 `script` 字段。两个文件都不能包含密钥明文。合并后的操作最多 256 KiB。导入会复制脚本内容，运行时无需访问原文件。可以在私人终端用 `keyper action show 名称` 查看已保存的版本。请检查目标地址、方法、输入、输出字段和完整脚本。批准时会校验操作源码、内置 SDK 和选中的 Python 解释器。重新导入同名操作会撤销原批准。

在仓库根目录选择下面任一示例。每个示例使用一组自动凭据，字段名均为 `token`。已有对应凭据时可跳过 `keyper add`。只在隐藏输入提示中录入密钥。

**GitHub 公开仓库。** 复用快速开始创建的 `github` 凭据，使用有[仓库元数据读取权限](https://docs.github.com/en/rest/repos/repos#list-repositories-for-the-authenticated-user)的令牌。[脚本](../examples/python/github-repos.py)每页读取 30 项，最多翻 5 页，跳过已归档仓库。`limit` 可取 1 到 50，默认 5。

```sh
keyper action import examples/python/github-repos.yaml --script examples/python/github-repos.py
keyper action test github.repos
keyper action approve github.repos
keyper run github.repos --input limit=3 --json
```

**GitLab 合并请求。** 使用能[读取项目合并请求](https://docs.gitlab.com/api/merge_requests/#list-project-merge-requests)的令牌。把 `123` 换成项目数字 ID。[脚本](../examples/python/gitlab-review.py)统计最近更新的 100 条开放合并请求，返回非草稿编号和草稿数量。若只授权一个项目，请在审批前把 URL 中的 `{{input.project}}` 换成固定项目 ID。

```sh
keyper add gitlab --mode managed --fields token
keyper action import examples/python/gitlab-review.yaml --script examples/python/gitlab-review.py
keyper action test gitlab.review
keyper action approve gitlab.review
keyper run gitlab.review --input project=123 --json
```

**构建通知签名。** 此操作会发送 POST 请求。请先将[模板](../examples/python/signed-event.yaml)里的 `https://example.invalid/events` 改成可信的测试地址。[脚本](../examples/python/signed-event.py)接收数字构建编号以及 `passed` 或 `failed` 状态。接收端需解析 JSON 请求体，对解码后的 `message` 字符串原样取 UTF-8 字节，计算 HMAC-SHA256，核对请求头 `X-Signature` 中的十六进制签名，并返回 `{"accepted":true}` 这样的 JSON。签名范围不含外层 JSON，仅适用于遵循该约定的服务。

```sh
keyper add hooks --mode managed --fields token
keyper action import examples/python/signed-event.yaml --script examples/python/signed-event.py
keyper action test hooks.notify
keyper action approve hooks.notify
keyper run hooks.notify --input build=17 --input status=passed --json
```

`action test` 只检查凭据绑定和指纹，不会执行代码。安装 Python 3 并加入 PATH 后，可运行 `go test -v -count=1 -run 'TestPythonExamples|TestPythonChat|TestTrustedPython' ./...`，使用虚构凭据在本地验证这些示例。

### 内联脚本与运行环境

也可以直接在 YAML 内写脚本，参见[内联模板](../providers/python.yaml)。例如，将 [GitLab 示例](../providers/gitlab.yaml) 的类型改为 `python`，再添加以下内容。

```yaml
script: |
  from keyper import client

  def main(project):
      rows = client.request(project=project)
      return [row["title"] for row in rows]
```

脚本接收公开参数，`client.request` 只能调用当前模板。返回可序列化为 JSON 的结果。默认只用 Python 3 标准库和内置助手，最多发起 20 次请求，总超时 60 秒。Python 隔离启动参数不构成安全沙箱，请审查脚本。

## 固定程序

[命令模板](../providers/command.yaml) 要求固定的绝对路径和静态参数。`env` 只接受静态公开配置。密钥用 `stdin: "{{secret.token}}"` 输入。需要换行时使用 YAML 多行字符串。程序可接触并留存明文，程序文件改变会要求重新审批，依赖和外部配置不在校验范围。不要批准通用解释器、Shell 或可加载不可信插件的工具。
