# Skill Security Center (SSC)

> 🛡️ AI Agent 技能安全扫描平台 — 核心功能使用 Python 标准库

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

---

## ✨ 为什么选择 SSC？

**独立基础设施** — 不经过 AI Agent，不消耗 token，直接调用内嵌安全引擎

**自包含** — 安全扫描引擎内嵌，不依赖任何外部技能或脚本，`git clone` 即可运行

**零依赖** — 核心 42 条威胁检测规则纯 Python 标准库实现，无需 pip install

---

## 🚀 快速开始

```bash
# 1. 克隆仓库
git clone https://github.com/lfxysssly-boop/skill-security-center.git
cd skill-security-center

# 2. 先验证命令入口，再启动本地服务
python -m ssc --help
python -m ssc web
```

另开终端运行 `curl -fsS http://127.0.0.1:18861/health`。HTTP 200 和 `status: ok` 只表明服务有响应，不代表首页、认证或技能扫描已经验证。

`python -m ssc doctor` 检查本地环境，要求 `SSC_SKILLS_DIR`（默认 `~/.ssc/skills`）和其中的 `.index.json` 已存在。未配置时返回非零，不等于服务不可用。自检会写入数据目录，请使用专用的可写目录；不要在无关资料目录中运行。

---

## 🛡️ 防御层级与安装

SSC 的防御体系分为**核心层**（始终可用）和**增强层**（需额外安装依赖）：

| 层级 | 能力 | 依赖 | 安装命令 |
|------|------|------|----------|
| 核心 | 42 条正则 + 反混淆 + 供应链检测 | 无（Python 标准库） | 无需额外安装 |
| 核心 | 审计钩子 + 身份证签名 | 无 | 无需额外安装 |
| 增强 | Bandit AST 深度分析 | bandit | `pip install bandit` |
| 增强 | Tree-sitter 多语言解析 | tree_sitter_languages | `python -m pip install tree_sitter==0.21.3 tree_sitter_languages==1.10.2` |
| 增强 | YARA 恶意模式匹配 | yara-python | `pip install yara-python` |
| 增强 | 二进制文件检测 | python-magic | `pip install python-magic` |
| 增强 | WASM 动态沙箱 | wasmtime | `pip install wasmtime` |
| 增强 | CodeQL 数据流分析 | CodeQL CLI | 见 [CodeQL 下载页](https://github.com/github/codeql-cli-binaries/releases) |
| 增强 | Semgrep 污点追踪 | semgrep | `pip install semgrep` |
| 增强 | CodeT5 语义分析 | torch + transformers | `pip install torch transformers` |

**可选的 Python 增强依赖**（不含 CodeQL CLI、Semgrep 和 CodeT5）：

```bash
python -m pip install -r requirements-full.txt
python -m pip check
python -I scripts/check_optional.py
```

检查脚本实际解析一行普通 Python 赋值，验证两个 Tree-sitter 包的接口兼容性。Linux 还需要系统库 `libmagic`。Windows 请使用与平台匹配的 libmagic 安装方式；不要把 Linux 镜像构建当作 Windows 验证。

---

## 📦 安装方式

### 裸机安装

```bash
git clone https://github.com/lfxysssly-boop/skill-security-center.git
cd skill-security-center

# 在虚拟环境中安装命令行入口和开发依赖
python -m pip install -e ".[dev]"
ssc --help
```

### Docker 部署

```bash
docker compose build
docker compose up -d --wait
curl -fsS http://127.0.0.1:18861/health
docker compose logs --tail 20 ssc

# 增强版是独立 CLI 镜像，默认显示帮助，不启动 Web 服务
docker build -f Dockerfile.full -t ssc:full .
docker run --rm ssc:full
docker run --rm -i ssc:full python -I - < scripts/check_optional.py
```

Compose 仅在宿主机 127.0.0.1 发布端口。默认不打包用户数据和技能。可按 `docker-compose.yml` 中的示例将已有技能目录只读挂载到 `/app/skills`。两个镜像均以 UID/GID 10001 运行。**复用旧数据卷前先备份**，确认这个用户对 `/app/data` 及已有文件有读写权限。镜像构建不会更改旧卷所有权，请勿删除旧卷。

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
├── ssc/web_server.py            ← Token 认证 + 仪表盘 + /health + /api/metrics
├── ssc/alerts.py                ← 告警通知
└── data/                        ← 用户私有数据（身份证、扫描记录）
```

---

## 📊 测试覆盖

以[当前提交的 CI 记录](https://github.com/lfxysssly-boop/skill-security-center/actions/workflows/ci.yml)为准。单元测试与镜像检查独立运行。历史 Ruff 问题按基线限制总量，不代表全库已通过 lint。

CI 只运行下列功能用例，不代表全量测试。

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_cli_entry.py tests/test_models.py tests/test_router.py tests/test_feedback.py tests/test_maintenance.py
```

---

## ⚠️ 能力边界

### 沙箱执行环境

在零依赖约束下，SSC 提供三层降级的受限执行环境：

| 层级 | 模式 | 说明 | 安全性 |
|------|------|------|--------|
| L1 | `wasmtime` | 真 WASM 沙箱（需 `pip install wasmtime`） | ✅ 隔离能力取决于运行时与配置 |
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
ssc scan --skill example-skill

# 启动 Web 界面
ssc web --port 18861

# 启动守护进程
ssc watch --interval 30

# 本地环境自检（需配置技能索引）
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
- [安全策略](docs/SECURITY.md)

---

## 🤝 贡献

欢迎贡献！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 📄 许可证

本项目采用 [MIT 许可证](LICENSE)。
