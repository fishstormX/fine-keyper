# Fine Keyper

[![CI](https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml/badge.svg)](https://github.com/fishstormX/fine-keyper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-5162cc)](LICENSE)
![Go 1.23.3+](https://img.shields.io/badge/Go-1.23.3%2B-087d98)
![macOS / Windows / Linux](https://img.shields.io/badge/macOS_·_Windows_·_Linux-252a3a)
[![Agent Skills](https://img.shields.io/badge/Agent_Skills-fine--keyper-6451ce)](skills/fine-keyper/SKILL.md)

> **Your agents can use your keys, but never see them.**

[English](README.md) · **简体中文** · [操作示例](docs/actions.zh-CN.md) · [Agent 使用指南](docs/agents.md) · [安全边界](SECURITY.md)

Fine Keyper 是一个独立运行的本地凭据管理器，供开发者、自动化脚本和 AI Agent 使用。你可以定义一个操作，绑定凭据并审核请求。以后只需按名称执行，调用者就能拿到业务结果，省去把 Token 写进对话的步骤。

```console
$ keyper run github.example --json
{"id":12345,"login":"octocat"}
```

上面是筛选后的示例结果。**自动模式不提供明文提取接口。** 若明确批准固定程序接收凭据，该程序仍可接触明文。请只批准可信的程序、脚本和服务。

## 功能

- **两种密钥模式**。手动模式可在再次验证后取回，自动模式只能通过批准的操作使用。支持一组多个字段、分组、标签、搜索、覆盖和停用。
- **执行前审核**。模板定义目标、请求方法和认证方式。修改模板或覆盖凭据后，原授权失效。
- **六套起步模板**。提供 GitHub、GitLab、OpenAI、HMAC、Python 和固定程序示例，支持请求头、查询参数、表单和 JSON 模板。
- **本地管理页面**。自带中英文、深浅色、凭据管理、操作审核和使用记录，无须注册。
- **Agent Skill**。向八种 Agent 分发统一的使用说明，也可以单独使用 CLI。
- **无人值守**。支持系统密钥库自动用钥，系统安全存储不可用时回退到密码解锁。

## 快速开始

安装 Git 和 **Go 1.23.3 或更高版本**。页面和 Skill 已内嵌，使用时无须 Node.js。只有运行 Python 操作时才需要 Python 3。

### 1. 从源码安装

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

若 `keyper` 已被占用，安装器会尝试 `fkeyper`。后续示例使用安装器打印的命令名。建议把安装目录加入长期 PATH。可设置 `KEYPER_BIN_DIR` 自定义目录，也可直接运行 `go build -o ./keyper .`，Windows 使用 `go build -o keyper.exe .`。

### 2. 创建并打开保险箱

```sh
keyper init
keyper ui
```

使用至少 12 个字符的独立密码，请自行妥善保存，无法重置。打开终端打印的本机地址，点击右上角「中文」，输入密码登录。使用期间保持终端运行。若不使用系统密钥库，首次初始化改用 `keyper init --manual`。

![使用虚构数据的本地凭据管理页](docs/images/credentials.png)

### 3. 运行第一个操作

在仓库根目录打开第二个终端，创建一组名为 `github` 的自动凭据。仅在隐藏输入提示出现后录入权限受限的 GitHub Token。示例访问 `GET https://api.github.com/user`，只返回账号和编号。

```sh
keyper add github --mode managed --fields token --group work
keyper action import providers/github.yaml
keyper action test github.example
keyper action approve github.example
keyper run github.example --json
```

`test` 只检查配置和绑定，不发送请求。批准前阅读完整 YAML，输入操作名确认。

也可以在管理页创建 `github` 凭据，字段名填 `token`，进入「模板 → github → 使用模板」，保存草稿，再到「操作」中审核并执行。

### 4. 安装 Agent Skill

```sh
keyper skill install --all
keyper skill status
keyper action list --json
```

新开一个 Agent 会话，尝试说「用 Fine Keyper 已批准的 github.example 查一下当前 GitHub 账号」。Skill 自身不包含凭据。详见 [Agent 使用指南](docs/agents.md)。

## 常用命令

| 用途 | 命令 |
| --- | --- |
| 检查安装和本地服务 | `keyper doctor --json` |
| 新建手动凭据 | `keyper add personal --mode manual` |
| 在私人终端验证密码并提取 | `keyper get personal` |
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
