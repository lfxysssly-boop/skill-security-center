# 在本机使用 SSC

SSC 是用于 **审查 AI Agent 技能目录**的本地工具。它从索引读取技能元数据，静态检查支持的代码和配置文件，在 SQLite 中保存结果和历史，并提供按关键词匹配、技能文档质量评分和本机仪表盘。它不会替你安装技能、评定发行者可信度或保证运行安全。

## 1. 准备一个新目录

SSC 读取 `SSC_SKILLS_DIR/.index.json`。如果现有工具已经生成同格式索引，可以直接指定该目录。SSC 当前**不自动发现或注册技能**，也不需要接入 Agent 宿主。先用下面的全新目录练习，不要覆盖已有索引。

```text
demo-skills/
  .index.json
  reading-notes/
    SKILL.md
    helper.py
```

`demo-skills/.index.json`（UTF-8）：

```json
{
  "skills": [
    {
      "name": "reading-notes",
      "category": "notes",
      "path": "reading-notes/SKILL.md",
      "description": "Use when you need to create reading notes and organize reading records.",
      "tags": ["reading", "notes"]
    }
  ]
}
```

`demo-skills/reading-notes/SKILL.md`：

```markdown
# Reading notes

## When to use
Use when taking notes on a book.

## Steps
Summarize each chapter in one sentence.
```

`demo-skills/reading-notes/helper.py`（SSC 在此流程只读取，不运行）：

```python
label = "reading notes"
```

`path` 是相对于技能根目录的路径，推荐用 `/`，Windows 导出的反斜杠路径也可读。令 `name` 唯一，只用字母、数字、下划线和连字符；它可以不同于文件夹名。保存这三个文件后，在仓库根目录用 Python 3.10 至 3.12 的虚拟环境安装。在运行 SSC 的每个终端设置相同的环境变量：

```bash
python -m pip install .
export SSC_SKILLS_DIR="$PWD/demo-skills"
export SSC_DATA_DIR="$PWD/demo-data"
```

PowerShell 对应设置：

```powershell
python -m pip install .
$env:SSC_SKILLS_DIR = Join-Path (Get-Location) "demo-skills"
$env:SSC_DATA_DIR = Join-Path (Get-Location) "demo-data"
```

## 2. 扫描、筛选与复查

```text
ssc status
ssc scan --skill reading-notes --json
python -m ssc scan --all --json
ssc quality --json
ssc route "reading notes" --json
ssc feedback reading-notes relevant --query "reading notes"
```

- 示例单次扫描应读取 1 个受支持的文件，显示 `files_scanned: 1`。**`passed` 表示扫描完成且没有高危或严重发现，不表示技能可信、没有任何风险，或未检查到的内容安全。**
- 有结果时看每个技能的 `status`、各级发现数、`files_scanned`、`files_unreadable`、实际使用层。仅含 `SKILL.md` 的技能可做质量评分，但核心代码/配置扫描返回 `skipped`，不能视为扫描通过。索引空、文件目录缺失、扫描失败或未扫描均不应当作成功退出。
- 文件内容不变时可复用缓存。修改内容会触发重扫；安装或变更增强组件后，用 `--force` 绕过旧缓存。历史记录存于 `SSC_DATA_DIR/ssc.db`；复用缓存不重复写一条新扫描历史。
- `quality` 按描述、结构、使用记录评分，不是安全评级。`route` 按目录元数据及反馈检索，不装载或执行技能。
- `ssc verify reading-notes` 在此示例应失败，因为没有本地签发的身份证。验签要求技能当前内容匹配已登记的卡及本机可信公钥，**不会给未登记技能自动背书**。项目当前没有面向终端用户的签发/分发 CLI；请由负责信任管理的人提供既有卡和可信公钥，勿自动信任卡内的公钥。已有卡由旧实现将符号链接计入哈希的，需按本地签发流程重新核对，不能直接重写来消除不一致。

## 3. 本机仪表盘

同一 `SSC_DATA_DIR` 下先运行 `ssc web --regenerate-token`，把显式生成的 Token 留在自己终端。再运行 `ssc web`，打开 `http://127.0.0.1:18861/` 并把 Token 粘贴到页面。不要把 Token 拼入仪表盘地址或分享截图。若用 Compose，在服务启动后用 `docker compose exec ssc ssc web --regenerate-token` 生成同一数据卷下的 Token。默认 Compose 只发布在本机回环地址。

登录后，确认索引和质量统计，选中技能点击 **Scan**，或查看 CLI 与 Web 共用的扫描历史。若只命中缓存不会产生新一行。重启后历史仍在，目录索引在服务启动时重读。HTTP `/health` 有响应只说明进程活着。`ssc doctor` 检查索引格式和本地环境，不会代替实际扫描。

### 检查范围

默认正则层检查支持的代码/配置后缀。正常扫描可选用 Bandit 和 Tree-sitter 静态分析；看每次结果的 `layers_used`，不要把组件“能导入”当作“本次已用”。其余增强模块是单独接口或组件，不能由安装包、探活或本示例推定已参与。这不是联网部署、敌对样本、沙箱逃逸或外部 Agent 集成的验收。
