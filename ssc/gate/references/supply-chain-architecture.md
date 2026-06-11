# 供应链检查架构（v5.4.2）

## 扫描模式

`supply_chain_checker.py` 支持三种扫描模式，通过 `scan_mode` 参数控制：

| 模式 | 行为 | 适用场景 | CLI 参数 |
|------|------|----------|----------|
| `quick` | 仅扫描新增/变更包 | cron 定期审计、快速检查 | `--supply-chain`（默认） |
| `full` | 全量扫描所有包（忽略缓存） | 首次安装、用户主动深度扫描 | `--supply-chain --full` |
| `interactive` | 有缓存时展示选项 | Hermes 对话中手动触发 | `--supply-chain --interactive` |

### 交互模式流程

```
检测到已缓存的审计结果（2026-05-29 审计，共 6 个依赖）
上次扫描: 全部通过
当前依赖总数: 6
选择扫描模式：
1. 跳过深扫（使用缓存结果，最快）
2. 仅扫描变更和新增（推荐，约 30 秒，覆盖 3 个包）
3. 全量重新扫描（最安全，约 2 分钟，覆盖所有包）
回复 1、2 或 3
```

CLI 模式：`input()` 等待用户输入 1/2/3。
Hermes 对话模式：返回 `interactive_msg`，由 agent 展示给用户。

### npm-scan 分层架构

```
Layer 1: scan-lockfile (始终执行, ~2s)
  └── ATK-007 域名抢注 + ATK-011 传递性传播

缓存对比 (身份证 dependency_audit 字段)
  └── lockfile 包列表 vs 缓存 → 找出 new + changed 包

Layer 2: scan <pkg> (仅对 new/changed 包, 每个 ~5s)
  └── 15 个检测器全量执行
```

`full` 模式下 Layer 2 对所有包执行（`to_scan = list(current_pkgs.keys())`）。
`quick` 模式下 Layer 2 仅对 `new_pkgs + changed_pkgs` 执行。
`interactive` 模式下返回选项，等用户选择后重新调用。

## 非主流语言安装指引

当检测到依赖文件但对应运行时不可用时，输出安装指引而非静默跳过：

```python
TOOL_INSTALL_GUIDE = {
    "bundler-audit": "gem install bundler-audit && bundler-audit update",
    "cargo-audit": "cargo install cargo-audit && cargo audit update",
    "govulncheck": "go install golang.org/x/vuln/cmd/govulncheck@latest",
    "composer-audit": "PHP 8.1+ 已内置 composer audit，无需额外安装",
}
```

审计函数返回 `unaudited=True` + `install_guide` + `dep_file` + `language` 字段。
`check_supply_chain` 收集为 `unaudited` 字典，写入身份证 `dependency_audit.unaudited`。

## 身份证 dependency_audit 完整结构

```json
{
  "dependency_audit": {
    "last_deep_scan": "2026-05-29T00:06:23+08:00",
    "scanned_packages": {
      "lodash@4.17.21": {"version": "4.17.21", "risk_score": "0", "findings_count": 0}
    },
    "unaudited": {
      "Cargo.toml": "Rust运行时不可用 — 安装指引: cargo install cargo-audit && cargo audit update"
    }
  }
}
```
