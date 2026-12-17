# 在本机使用 SSC

SSC 是 **AI Agent 技能目录的本机审查工具**。它静态检查受支持的代码与配置，把扫描历史写入 SQLite，并提供关键词路由、文档质量评分和本机仪表盘。它不会替你安装、运行技能或判断发行者身份。

## 1. 准备一个新目录并登记

在仓库根目录用 Python 3.10 至 3.12 的虚拟环境安装。先新建以下示例目录，不要覆盖已有资料：

```text
demo-skills/
  reading-notes/
    SKILL.md
    helper.py
```

`demo-skills/reading-notes/SKILL.md`:

```markdown
# Reading notes

## When to use
Use when taking notes on a book.

## Steps
Summarize each chapter in one sentence.
```

`demo-skills/reading-notes/helper.py`（这里只静态读取，不运行）：

```python
label = "reading notes"
```

在每个运行 SSC 的终端配置相同目录。Bash：

```bash
python -m pip install .
export SSC_SKILLS_DIR="$PWD/demo-skills"
export SSC_DATA_DIR="$PWD/demo-data"
```

PowerShell：

```powershell
python -m pip install .
$env:SSC_SKILLS_DIR = Join-Path (Get-Location) "demo-skills"
$env:SSC_DATA_DIR = Join-Path (Get-Location) "demo-data"
```

两种环境都使用：

```text
ssc catalog add reading-notes reading-notes --category notes --description "Use to create reading notes." --tag reading
ssc catalog list --json
ssc status --json
```

`catalog add` 仅在 `SSC_SKILLS_DIR` 下登记明确指定的目录或 `SKILL.md`，不扫描、不签发，也不下载、执行或安装技能。它会创建或追加 `.index.json`，不会改写其他条目的字段或覆盖重复名称。其他宿主提供的同格式索引也能继续使用，SSC 不接管宿主的自动发现。用 `/` 写相对路径最便于迁移，导出的 Windows 反斜杠路径也可读。

兼容格式如下。已有索引直接使用，无须重建；只有用其他工具维护时才需要手动编辑：

```json
{
  "skills": [
    {
      "name": "reading-notes",
      "category": "notes",
      "path": "reading-notes/SKILL.md",
      "description": "Use to create reading notes.",
      "tags": ["reading"]
    }
  ]
}
```

## 2. 扫描、筛选与人工复核

```text
ssc scan --skill reading-notes --json
python -m ssc scan --all --json
ssc quality --json
ssc route "reading notes" --json
ssc feedback reading-notes relevant --query "reading notes"
```

- 示例应读取 1 个受支持的文件。`passed` 表示静态扫描完成且没有高危或严重发现，并不表示技能可信、没有任何风险或可以运行。检查 `files_scanned`、`files_unreadable`、`layers_used`。只有 `SKILL.md` 的技能可以评分，但不算完成了代码与配置扫描，结果为 `skipped`。
- `quality` 是描述、结构和使用度评分，不是安全评级。`route` 检索索引元数据并使用反馈，不会运行推荐技能。
- 内容不变时可复用缓存。缓存命中不重复写一条历史；修改内容会触发重扫。变更可选检查组件后，用 `--force` 绕过旧缓存。真正的历史记录在 `SSC_DATA_DIR/ssc.db`。

## 3. 记录本机人工复核结论（可选）

没有卡时，`ssc verify reading-notes` 应失败。不要对不了解或未审查的技能签发。先人工阅读本机文件、确认实际抽查范围，再由负责复核的人执行：

```text
ssc identity issue reading-notes --reviewed
ssc verify reading-notes
```

`--reviewed` 是操作者的声明，不是软件替你完成了人工复核。签发重新实际扫描，要求读到了至少一个支持的文件、没有读取错误且无高危或严重发现，才记录签发时的本机文件内容和相对路径快照。它不为发行者、不可扫描文件或运行权限背书，也不是分发签名的 PKI 服务。忽略目录不会纳入快照；链接文件和链接目录不能签发。

首次显式签发会为此数据目录创建本机密钥。请把 `keys/ecdsa_private.key` 保存在仅自己可读的位置，不要上传、分享或复制到不受信环境。验签及备注查询不会创建密钥。不完整或不匹配的密钥需恢复原有文件，不会自动替换。建议放在支持硬链接的本机文件系统（如 Windows NTFS）；签发密钥的两个文件不是一次性共同发布，失败时需要核对和恢复原有完整密钥。

改动或更名文件会让新式卡过期。复核新版本、备份旧卡后，明确用 `ssc identity issue reading-notes --reviewed --replace` 重新签发既有本机卡；这不会轮换密钥。旧卡仍按原有哈希格式验证，不代表含有新版路径快照。`whitelist` 仅编辑已验证卡上的签名复核备注，不会隐藏发现或关闭扫描规则。

## 4. 日常增量检查与本机仪表盘

```text
ssc watch --once --json
ssc status --json
ssc web --issue-token
ssc web
```

- `watch --once` 只做一轮并退出；`ssc watch --interval 30` 由你在本机启动并前台运行，Ctrl+C 停止。`unchanged` 是没有重扫，不是安全通过。缺索引、空目录、格式错误、未扫描或无法读取、需复核是不同状态；单次执行遇到这些情况会返回非零。
- 最近一次增量状态和实际检查时间写入 `ssc.db`。发现需要处理的增量状态时，本机通知写入 `alerts.db`，Web 读的是落盘记录，在仪表盘点 Refresh 可查看；重启后仍可查、可全部标记已读。没有发送外部通知。维护命令当前只清理扫描历史与路由反馈，不清理通知。
- 打开 `http://127.0.0.1:18861/`，把显式发放的 Token 粘贴到页面，不要把 Token 放到地址或分享截图。新发放不会吊销旧 Token；用 `--list-tokens` 查看前缀，必要时从可信终端执行 `--revoke-token` 或 `--revoke-all`。旧命令 `--regenerate-token` 兼容，含义同发放新 Token。
- Dashboard 显示索引、CLI 与 Web 共用的扫描历史、质量、最近一次增量检查和本机通知。Web 读取启动时的索引；新增登记后重启 Web 再查看。Compose 默认只监听宿主机回环，启动后运行 `docker compose exec ssc ssc web --issue-token` 发放同一数据卷的 Token。
- `GET /api/alerts/stream` 是有限长度的已落盘快照，读完即关闭；不是实时推送。`/health` 有回应只意味着进程可访问，`doctor` 只检查本机配置，不扫描目录或验证沙箱隔离。

### 组件与边界

`ssc scan --layers --json` 的 `integrated` 表示普通扫描入口是否调用该组件，`available` 表示探测到组件或其本地先决条件。看每次的 `layer_files` 判断实际读了多少文件；一旦 `layer_errors` 记录失败，本次扫描按未完成处理而不是默默记 0 发现。默认正则只读支持的代码和配置；Bandit 和 Tree-sitter 可选地参与。其他仓库内组件没有由此自动接入，MiniLM 状态查询不加载模型，不因 Wasmtime 可导入就证明隔离。本流程没有运行待检技能、敌对样本或接入外部 Agent，也不是生产部署验收。
