# Skill Security Center (SSC)

> 🛡️ AI Agent 技能安全扫描平台 — 零依赖、一键部署、自包含

[![Tests](https://img.shields.io/badge/tests-163%20passing-brightgreen)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED.svg)](https://www.docker.com/)

---

## ✨ 为什么选择 SSC？

**独立基础设施** — 不经过 AI Agent，不消耗 token，直接调用内嵌安全引擎

**自包含** — 安全扫描引擎内嵌，不依赖任何外部技能或脚本，`git clone` 即可运行

**零依赖** — 核心 42 条威胁检测规则纯 Python 标准库实现，无需 pip install

**生产就绪** — SQLite WAL 模式、原子写入、断路器、ECDSA 身份证签名、Token 认证、自动恢复

---

## 🚀 快速开始

```bash
# 1. 克隆仓库
git clone https://github.com/ssc-project/skill-security-center.git
cd skill-security-center

# 2. 配置 skills 目录（可选，默认扫描 ~/.ssc/skills）
export SSC_SKILLS_DIR=/path/to/your/skills

# 3. 启动 Web 界面
python3 -m ssc web

# 4. 打开浏览器
# http://localhost:18861/?token=***
```

**3 条命令，30 秒内跑起来。** 不需要安装任何东西。

---

## 🛡️ 防御层级与安装

SSC 的防御体系分为**核心层**（始终可用）和**增强层**（需额外安装依赖）：

| 层级 | 能力 | 依赖 | 安装命令 |
|------|------|------|----------|
| 核心 | 42 条正则 + 反混淆 + 供应链检测 | 无（Python 标准库） | 无需额外安装 |
| 核心 | 审计钩子 + 身份证签名 | 无 | 无需额外安装 |
| 增强 | Bandit AST 深度分析 | bandit | `pip install bandit` |
| 增强 | Tree-sitter 多语言解析 | tree_sitter_languages | `pip install tree_sitter_languages` |
| 增强 | YARA 恶意模式匹配 | yara-python | `pip install yara-python` |
| 增强 | 二进制文件检测 | python-magic | `pip install python-magic` |
| 增强 | WASM 动态沙箱 | wasmtime | `pip install wasmtime` |
| 增强 | CodeQL 数据流分析 | CodeQL CLI | 见 [CodeQL 下载页](https://github.com/github/codeql-cli-binaries/releases) |
| 增强 | Semgrep 污点追踪 | semgrep | `pip install semgrep` |
| 增强 | CodeT5 语义分析 | torch + transformers | `pip install torch transformers` |

**一键安装全部增强层**（不含 CodeQL CLI 和 CodeT5，因体积较大）：

```bash
pip install -r requirements-full.txt
```

安装后运行 `ssc doctor` 确认各层状态。SSC 的核心功能不依赖任何增强层，零依赖开箱即用。增强层让检测深度从"血常规"升级到"全身 CT"——选择权在你手里。

> **Windows 用户注意**：
> - **建议使用 Python 3.12** 以获得全部可选依赖的预编译支持。[下载 Python 3.12](https://www.python.org/downloads/release/python-31210/)
> - `python-magic` 在 Windows 上需要改用 `pip install python-magic-bin`
> - `yara-python` 和 `tree_sitter_languages` 在 Python 3.14 上暂无预编译 wheel，需 Python ≤ 3.12
> - Semgrep 官方支持 Windows，但无 Python 3.14 预编译包
> - CodeQL CLI 需单独下载，见上方链接
> - `wasmtime` 使用 universal wheel，支持所有 Python 版本和平台
> - 详见 `requirements-full.txt` 中的说明

---

## 📦 安装方式

### 裸机安装

```bash
git clone https://github.com/ssc-project/skill-security-center.git
cd skill-security-center

# 配置 skills 目录（可选）
export SSC_SKILLS_DIR=/path/to/your/skills

# 运行测试
python3 -m pytest tests/ -v

# 启动 Web
python3 -m ssc web

# 启动守护进程（后台扫描）
python3 -m ssc watch --interval 30
```

### Docker 部署

```bash
# 构建镜像
docker compose build

# 启动服务（如需挂载外部 skills 目录，编辑 docker-compose.yml）
docker compose up -d

# 查看日志
docker logs ssc --tail 20
```

---

## 🏗️ 架构

```
SSC (完全自包含)
├── ssc/gate/                    ← 内嵌安全引擎（42 条规则，零依赖）
│   ├── security_scan.py         ← 主扫描器（集成所有子模块）
│   ├── code_patterns.py         ← AST 功能模式识别（文件读写、HTTP 请求等）
│   ├── deobfuscator.py          ← 反混淆（base64/hex/字符串拼接还原）
│   ├── supply_chain_checker.py  ← 供应链检测（Levenshtein typosquatting）
│   ├── identity_signer.py       ← 身份证 ECDSA 签名
│   ├── sandbox.py               ← 三层降级沙箱（WASM/进程/audit hook）
│   ├── isolation.py             ← 扫描隔离 + 审计钩子
│   ├── binary_checker.py        ← 二进制文件检测（含 YARA Layer 4，可选，需 pip install yara-python）
│   ├── codet5_analyzer.py       ← ML 代码分析（可选，需 torch）
│   ├── bandit_scanner.py        ← Bandit AST 深度扫描（可选，需 pip install bandit）
│   ├── tree_sitter_scanner.py   ← 多语言 AST 解析（可选，需 pip install tree_sitter）
│   ├── security_scan.py         ← 扫描引擎主入口（含 CodeQL/Semgrep 外部脚本接口，可选）
│   └── references/              ← 威胁模式文档
├── ssc/scanner.py               ← 调用内嵌引擎
├── ssc/router.py                ← BM25 + Feedback Boost
├── ssc/web_server.py            ← Token 认证 + 仪表盘 + /health + /metrics
├── ssc/notify.py                ← 告警通知
└── data/                        ← 用户私有数据（身份证、扫描记录）
```

**不依赖任何外部技能、脚本或服务。** 一个 git clone，全功能可用。

**可选增强模块**（标注 ⚠️ 的模块尚未实现，不影响核心功能）：

---

## 📊 测试覆盖

| 类别 | 数量 | 说明 |
|------|------|------|
| 攻击测试 | 70 | 验证防御有效（删除防御代码则测试失败） |
| 功能测试 | 94 | 验证逻辑正确 |
| **总计** | **163** | 11/11 doctor 检查通过 |

### 已知测试缺口

以下 5 个模块无专门测试，但**均不在 `scan --all` 关键路径上**：

| 模块 | 功能 | 调用方式 | 风险等级 |
|------|------|----------|----------|
| `code_patterns.py` | AST 功能模式识别 | 仅 `--patterns` CLI | 🟡 低 |
| `bandit_scanner.py` | Bandit AST 深度扫描 | 仅 `--bandit` CLI | 🟡 低 |
| `tree_sitter_scanner.py` | 多语言 AST 解析 | 仅 `--tree-sitter` CLI | 🟡 低 |
| `binary_checker.py` | 二进制文件检测 | 仅 `--binary` CLI | 🟡 低 |
| `codet5_analyzer.py` | ML 代码分析 | 仅独立调用 | 🟡 低 |

**核心安全路径测试覆盖率**: 100%（42 条正则 + 反混淆 + 供应链 + 沙箱 + 隔离 + 签名 + 白名单）

---

## ⚠️ 能力边界

### 沙箱执行环境

在零依赖约束下，SSC 提供三层降级的受限执行环境：

| 层级 | 模式 | 说明 | 安全性 |
|------|------|------|--------|
| L1 | `wasmtime` | 真 WASM 沙箱（需 `pip install wasmtime`） | ✅ 真正隔离，无法逃逸 |
| L2 | `process` | 进程级隔离 + audit hook（默认） | ⚠️ 能阻止大部分常见恶意行为 |
| L3 | `audit_hook_only` | 纯行为捕获，无进程隔离 | ⚠️ 仅捕获 Python 层面调用 |

**默认模式**：L2（进程级隔离）

**触发条件**：扫描发现 critical/high 级别威胁时自动启用沙箱行为捕获

**能力限制**：
- L2 进程级隔离能阻止大部分常见恶意行为，但**无法防御针对操作系统内核的逃逸攻击**
- `resource` 模块为 Unix-only，Windows/部分 WSL 环境不可用，此时 L2 跳过资源限制但不降级到 L3
- 审计钩子只能捕获 Python 层面的调用，**无法阻止原生系统调用或 fork 子进程**

**建议**：如果你的环境中存在高价值的敏感数据，建议额外使用专用沙箱方案（如 gVisor、Firecracker）。

### 其他限制

- **可选增强模块**：Bandit AST、tree-sitter、CodeT5 等可选模块不可用时自动降级，不影响核心功能
- **供应链检测**：基于 Levenshtein 距离的 typosquatting 检测有误报风险，需人工确认
- **反混淆**：支持 hex/base32/base64 递归解码和字符串拼接还原，但无法对抗高级混淆（如控制流平坦化）

---

## 🛠️ 使用指南

### 配置

SSC 支持通过环境变量配置（`SSC_*` 前缀）：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `SSC_SKILLS_DIR` | `~/.ssc/skills` | Skills 目录路径 |
| `SSC_DATA_DIR` | `./data` | 数据目录路径（身份证、扫描记录） |
| `SSC_WEB_HOST` | `127.0.0.1` | Web 服务器监听地址 |
| `SSC_WEB_PORT` | `18861` | Web 服务器端口 |
| `SSC_MAX_WORKERS` | `3` | 并发扫描 worker 数 |

### 常用命令

```bash
# 系统状态
ssc status

# 扫描所有技能
ssc scan --all

# 扫描单个技能
ssc scan <skill-name>

# 启动 Web 界面
ssc web --port 18861

# 启动守护进程
ssc watch --interval 30

# 系统健康检查
ssc doctor

# 数据维护
ssc maintenance --retention 90 --vacuum
```

### 可选增强

SSC 核心功能零依赖。以下为可选增强，不安装不影响核心功能：

| 包 | 用途 | 不装会怎样 |
|---|---|---|
| `bandit` | Python AST 深度扫描 | 跳过 AST 层，用正则检测 |
| `tree_sitter` | 多语言 AST 解析 | 跳过，用正则检测 |
| `python-magic` | 文件类型检测 | 跳过二进制检测 |
| `yara-python` | YARA 规则匹配 | 跳过 YARA 规则 |
| `torch` + `transformers` | ML 代码分析 | 跳过 CodeT5 分析 |

---

## 📊 性能基线 (SLO)

| 指标 | 目标 | 实测 |
|------|------|------|
| 缓存命中扫描 | < 1.0s | 0.3s |
| 首次全量扫描 | < 60s | 37s |
| 内存占用 | < 100MB | 30.5MB |
| 缓存命中率 | > 95% | 98.2% |
| Docker 镜像 | < 200MB | 179MB |

---

## 📚 文档

- [架构设计](docs/ARCHITECTURE.md)
- [API 参考](docs/API.md)
- [部署指南](docs/DEPLOYMENT.md)
- [安全策略](docs/SECURITY.md)

---

## 🤝 贡献

欢迎贡献！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 📄 许可证

本项目采用 [MIT 许可证](LICENSE)。
