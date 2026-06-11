# Security Gate 需求清单

> **提交日期**: 2026-06-03
> **提交人**: SSC 项目组
> **审核人**: 待定
> **优先级**: P0（阻塞开源发布）

---

## 背景

SSC (Skill Security Center) 通过 subprocess 调用 Security Gate CLI 的 `--json` 模式进行安全扫描。当前两个系统之间的接口存在以下隐患：

1. `--json` 输出结构未锁定，字段变更会静默破坏 SSC 解析
2. 无法批量扫描指定技能子集（只能全量或单个）
3. 冒号技能名（如 `ckm:brand`）导致 28 个 error
4. hash 计算范围未文档化，SKIP_DIRS 对齐靠人工
5. 无版本号输出，契约测试无法确认对接的是哪个版本

---

## 需求清单

### R1: `--json` 输出结构锁定（P0）

**需求**: `--json` 输出的字段名、类型、嵌套层级必须用版本号锁定。

**当前问题**: SSC 解析 `--json` 输出依赖固定字段名（如 `status`、`threats`、`scan_time`）。如果 Gate 静默重命名字段，SSC 会崩溃。

**期望行为**:
```json
{
  "schema_version": "1.0",
  "skill_name": "my-skill",
  "status": "PASS",
  "threats": [],
  "scan_time": 0.5,
  "hash": "sha256:abc123..."
}
```

- 输出顶层必须包含 `schema_version` 字段
- 字段变更时 `schema_version` 递增（如 `1.0` → `1.1`）
- SSC 契约测试会检查 `schema_version` 是否兼容

**验收标准**: `security_scan.py --audit <skill> --json` 输出包含 `schema_version` 字段。

---

### R2: 批量审计指定技能（P0）

**需求**: 支持 `--audit-list <file.txt>` 参数，只扫描文件中列出的技能。

**当前问题**: `--audit-all` 遍历所有技能（571 个，耗时 37s），无法只扫描指定子集。SSC 的增量扫描需要按列表扫描。

**期望行为**:
```bash
# 从文件读取技能名列表
echo -e "skill-a\nskill-b\nskill-c" > scan_list.txt
python3 security_scan.py --audit-list scan_list.txt --json

# 输出：JSON 数组，每个元素是一个技能的扫描结果
[
  {"skill_name": "skill-a", "status": "PASS", ...},
  {"skill_name": "skill-b", "status": "WARN", ...},
  {"skill_name": "skill-c", "status": "FAIL", ...}
]
```

**验收标准**:
- `--audit-list` 接受文件路径，每行一个技能名
- 输出为 JSON 数组
- 不存在的技能名跳过并记录 WARNING（不中断批量）

---

### R3: 技能名校验规则统一（P0）

**需求**: 在身份证生成和扫描时，统一技能名校验规则，拒绝非法字符。

**当前问题**: 冒号技能名（`ckm:brand`、`ckm:design` 等 28 个）在 Gate 侧导致 error，SSC 侧只能跳过并记 WARNING。这 28 个技能永远无法被扫描。

**期望行为**:
- Gate 定义合法技能名正则：`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`
- 在 `--generate-id` 和 `--audit` 时校验技能名
- 非法名称输出明确错误：`{"error": "invalid_skill_name", "name": "ckm:brand", "hint": "rename to ckm-brand"}`
- 提供 `--fix-names` 命令，自动重命名目录（`:` → `-`）

**验收标准**: `--audit ckm:brand --json` 返回结构化错误而非 traceback。

---

### R4: hash 计算范围文档化 + 对齐（P0）

**需求**: `compute_dir_hash()` 的 SKIP_DIRS 和 SKIP_FILES 必须文档化，并提供对齐校验接口。

**当前 Gate 实现**:
```python
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "registry"}
SKIP_FILES = {"threat-patterns.md", "security_scan.py", ...}
SCANNABLE_EXTS = {".py", ".sh", ".md", ".json", ".yaml", ".yml", ...}
```

**SSC 需要**:
1. Gate 输出中包含 `hash_params` 字段，列出实际使用的 SKIP_DIRS、SKIP_FILES、SCANNABLE_EXTS
2. SSC 契约测试对比 Gate 的 `hash_params` 与自身配置
3. 如果不一致，契约测试 FAIL 并输出差异

**验收标准**:
```bash
python3 security_scan.py --audit my-skill --json | jq '.hash_params'
# 输出: {"skip_dirs": [...], "skip_files": [...], "scannable_exts": [...]}
```

---

### R5: `--version` 输出（P0）

**需求**: 支持 `--version` 参数，输出版本号和 git commit hash。

**当前问题**: SSC 契约测试无法确认当前对接的是哪个版本的 Gate。如果 Gate 更新了但版本号不变，契约测试可能误判。

**期望行为**:
```bash
python3 security_scan.py --version
# 输出: security-skill-gate v5.4.4 (commit: abc1234)

python3 security_scan.py --version --json
# 输出: {"name": "security-skill-gate", "version": "5.4.4", "commit": "abc1234"}
```

**验收标准**: `--version` 输出包含版本号和 commit hash。

---

### R6: `--audit-all` 增量模式（P1）

**需求**: `--audit-all` 支持 `--since <timestamp>` 参数，只扫描指定时间后修改过的技能。

**当前问题**: 全量扫描 571 个技能耗时 37s，但通常只有少数技能有变更。

**期望行为**:
```bash
# 只扫描最近 1 小时内修改过的技能
python3 security_scan.py --audit-all --since "2026-06-03T00:00:00" --json
```

**验收标准**: `--since` 参数过滤目录 mtime，跳过未修改的技能。

---

### R7: 身份证自动更新（P1）

**需求**: 当技能内容变更导致 hash 不一致时，支持 `--auto-update-id` 自动更新身份证。

**当前问题**: 技能更新后，身份证 hash 过期，需要手动重新生成。

**期望行为**:
```bash
python3 security_scan.py --audit my-skill --auto-update-id --json
# 如果 hash 不一致，自动更新身份证并输出 "id_updated": true
```

**验收标准**: `--auto-update-id` 在 hash 不一致时自动更新身份证。

---

### R8: 扫描结果缓存（P2）

**需求**: 支持 `--cache-dir <path>` 参数，缓存扫描结果，避免重复扫描。

**当前问题**: SSC 自己实现了缓存层，但 Gate 内部没有缓存，每次扫描都重新计算。

**期望行为**:
```bash
python3 security_scan.py --audit my-skill --cache-dir /tmp/ssc-cache --json
# 如果技能 hash 未变，返回缓存结果
```

**验收标准**: 相同 hash 的技能第二次扫描耗时 < 0.1s。

---

## 资源需求

| 需求项 | 内容 | 用途 |
|--------|------|------|
| Gate 代码仓库访问权限 | 读写权限 | 修改 Gate 代码 |
| 测试技能数据集 | 50 个包含各种威胁类型的技能 | 契约测试验证 |
| Gate 维护者联系方式 | 沟通接口变更 | 契约测试维护 |

---

## 时间线

| 需求 | 优先级 | 预计工期 | 依赖 |
|------|--------|---------|------|
| R1: schema_version | P0 | 1 天 | 无 |
| R2: --audit-list | P0 | 1 天 | 无 |
| R3: 技能名校验 | P0 | 2 天 | R1 |
| R4: hash_params | P0 | 1 天 | R1 |
| R5: --version | P0 | 0.5 天 | 无 |
| R6: --since | P1 | 1 天 | R2 |
| R7: --auto-update-id | P1 | 1 天 | R4 |
| R8: --cache-dir | P2 | 2 天 | R1 |

**总计**: 9.5 天（P0 = 5.5 天，P1 = 2 天，P2 = 2 天）

---

## 验收流程

1. Gate 维护者实现需求
2. SSC 契约测试自动验证
3. 如果契约测试通过，SSC 侧无需修改
4. 如果契约测试失败，SSC 侧适配并更新契约

---

*v1.0 — 2026-06-03*
