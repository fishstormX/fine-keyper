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

- `action create NAME --template gitlab --credential gitlab` 打开编辑器。`action edit NAME` 修改草稿，`action export NAME` 打印 YAML，`action disable NAME` 撤销批准，`action delete NAME` 删除。导入会覆盖同名草稿，保存后需重新审核。
- 只支持固定 HTTPS 目标，不跟随重定向。GET、POST、PUT、PATCH、DELETE 均可。路径参数限单段，查询参数放入 `query`。多个普通参数重复传入 `--input 名称=值`。
- `headers`、`query`、`json`、`form` 使用字符串映射，后两者二选一。Basic Auth 可用 `basic: ["{{secret.username}}", "{{secret.password}}"]`，建凭据时使用 `--fields username,password`。
- [HMAC 示例](../providers/hmac.yaml) 使用占位域名，使用前请替换。`message` 指定实际签名的 UTF-8 文本；算法可选 sha256 或 sha512，编码为 hex 或 base64，使用 `{{signature}}` 引用结果。云厂商特定签名流程需要额外适配。
- `output` 筛选 JSON 对象或对象数组的顶层字段。仅对可信响应省略。请求超时 25 秒，结果上限 2 MiB，上游错误不返回响应正文。

## Python

将 [GitLab 示例](../providers/gitlab.yaml) 的类型改为 `python`，再添加：

```yaml
script: |
  from keyper import client

  def main(project):
      rows = client.request(project=project)
      return [row["title"] for row in rows]
```

脚本接收公开参数，`client.request` 只能调用当前模板。返回可序列化为 JSON 的结果。默认只用 Python 3 标准库和内置助手，最多发起 20 次请求，总超时 60 秒。Python 隔离启动参数不构成安全沙箱，请审查脚本。

## 固定程序

[命令模板](../providers/command.yaml) 要求固定的绝对路径和静态参数。可用 `env` 注入环境变量，或用 `stdin: "{{secret.token}}"` 输入。需要换行时使用 YAML 多行字符串。程序可接触并留存明文，程序文件改变会要求重新审批，依赖和外部配置不在校验范围。不要批准通用解释器、Shell 或可加载不可信插件的工具。
