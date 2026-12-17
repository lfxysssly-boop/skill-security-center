# Skill Security Center (SSC)

> 🛡️ AI Agent 技能安全扫描平台 — 核心功能使用 Python 标准库

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

---

## ✨ 为什么选择 SSC？

**独立基础设施** — 不经过 AI Agent，不消耗 token，直接调用内嵌安全引擎

**自包含** — 安全扫描引擎内嵌，不依赖任何外部技能或脚本，`git clone` 即可运行

**零依赖** — 核心静态扫描不依赖非标准库。可明确登记已有本机目录或读取现有索引；不会自动安装或执行技能。

---

## 🚀 本机起步

先看[本机使用与验收示例](docs/LOCAL_WORKFLOW.md)。用 `ssc catalog add NAME PATH` 明确登记已有本机目录；也可用兼容的宿主索引。登记不代表扫描或受信。

扫完并人工复核后，才用 `ssc identity issue NAME --reviewed` 记录本机快照，再用 `ssc verify NAME` 验证。`ssc watch --once --json` 可以单轮复查；`ssc status --json` 显示已记录的结果，通知与确认状态在本机持久化。

默认扫描对支持的代码和配置运行 **26 条**正则规则及反混淆预处理。运行 `ssc scan --layers` 查看组件状态，查看每次扫描的 `layers_used` 确认实际参与。可选 Bandit 和 Tree-sitter 在匹配的文件类型上执行静态分析。源码中的其他增强组件不一定由这一入口调用。

```bash
python -m pip install -r requirements-full.txt
python -m pip check
python -I scripts/check_optional.py
```

可选检查会用已安装的 SSC 静态读几种普通源码，核对每层真实读取文件数；不验证恶意样本识别或隔离。Linux 还需系统库 `libmagic`；Windows 使用相匹配的 libmagic 安装方式。Tree-sitter 版本搭配见依赖清单。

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
docker compose exec ssc ssc web --issue-token

# 增强版是独立 CLI 镜像，默认显示帮助，不启动 Web 服务
docker build -f Dockerfile.full -t ssc:full .
docker run --rm ssc:full
docker run --rm -i ssc:full python -I - < scripts/check_optional.py
```

Compose 仅在宿主机 127.0.0.1 发布端口。默认不打包用户数据和技能。可按 `docker-compose.yml` 中的示例将已有技能目录只读挂载到 `/app/skills`。两个镜像均以 UID/GID 10001 运行。**复用旧数据卷前先备份**，确认这个用户对 `/app/data` 及已有文件有读写权限。镜像构建不会更改旧卷所有权，请勿删除旧卷。

---

## 工作方式

`ssc/loader.py` 读取索引、保存 SQLite 数据；`ssc/scanner.py` 将索引路径交给内嵌扫描器；`ssc/router.py` 做元数据匹配和反馈加权；`ssc/web_server.py` 提供本机仪表盘和历史。注册、扫描、验签是三件不同的事；没有既有卡和本机受信公钥，`verify` 不会返回成功。

---

## 📊 测试覆盖

以[当前提交的 CI 记录](https://github.com/lfxysssly-boop/skill-security-center/actions/workflows/ci.yml)为准。单元测试与镜像检查独立运行。历史 Ruff 问题按基线限制总量，不代表全库已通过 lint。

CI 只运行下列功能用例，不代表全量测试。

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_cli_entry.py tests/test_models.py tests/test_router.py tests/test_feedback.py tests/test_maintenance.py tests/test_workflow.py
```

---

## 使用边界

- `/health` 只用于探活。`ssc doctor` 验证本地环境，不扫描目录。
- 登录仪表盘：同一数据目录执行 `ssc web --issue-token`、`ssc web`，打开本机首页后粘贴 Token。新发放不自动吊销旧 Token。API 仍兼容旧的查询参数认证；新界面只发请求头，不把 Token 放入页面或网页地址。
- 扫描没有发现不等于可信，不要将结果当作运行未知技能的授权。生产部署、外部 Agent、可疑样本及各沙箱隔离边界需单独评估。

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
ssc watch --once --json  # 单次；--interval 30 前台运行

# 本地环境自检（需配置技能索引）
ssc doctor

# 数据维护
ssc maintenance --retention 90 --vacuum
```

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
