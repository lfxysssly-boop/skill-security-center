# NemoClaw 与 security-skill-gate 互补关系

## 概述

NVIDIA NemoClaw (https://github.com/NVIDIA/NemoClaw) 是一个开源沙箱运行时参考栈，用于在 NVIDIA OpenShell 沙箱中安全运行 AI agent（支持 Hermes 和 OpenClaw）。

**关键数据：** TypeScript 项目，20k+ stars，Apache 2.0，alpha 状态（2026-03 起）。

## 防护层面划分

| | NemoClaw | security-skill-gate |
|---|---|---|
| **防护层** | 🏃 运行时（agent 执行时） | 🔍 安装前（skill 导入时） |
| **核心能力** | OpenShell 容器沙箱、网络策略(egress control)、硬化蓝图、推理路由 | 正则SAST + Bandit AST + CodeQL + 供应链 + YARA + 语义对齐 |
| **保护对象** | 整个 agent 进程（文件系统、网络、进程限制） | 单个 skill 的代码文件 |
| **类比** | 防盗门+监控（防入侵者进屋） | 甲醛检测（防有毒材料进家） |

## 嵌套关系

```
宿主机
 └── NemoClaw OpenShell 沙箱（保护 agent 运行时）
      └── security-skill-gate（分析可疑 skill 安装前）
```

## 互补方向

security-skill-gate 向 NemoClaw 互补方向发展的核心思路：

### 1. 安装前 → 运行时的衔接
- security-skill-gate 的身份证（registry/*.json）可以作为 NemoClaw 网络策略的输入
- 已扫描通过的 skill 可以自动获得更宽松的沙箱权限（白名单机制）
- 未扫描的 skill 默认最严格策略

### 2. 静态 → 动态的升级
- NemoClaw 沙箱内的 strace/行为日志可以反馈给 security-skill-gate 更新威胁模型
- security-skill-gate 的 YARA 规则可以部署到 NemoClaw 沙箱内做运行时检测

### 3. 供应链 → 运行时的闭环
- security-skill-gate 的供应链扫描（npm-scan, pip-audit）在安装时拦截
- NemoClaw 的网络策略在运行时限制 skill 的外部连接
- 两者结合实现：安装时查已知漏洞 + 运行时控实际行为

## 安装状态

- Docker Engine v29.5.2 已安装在 WSL (2026-05-31)
- NemoClaw 尚未安装（计划中）
- 安装命令：`export NEMOCLAW_AGENT=hermes && curl -fsSL https://www.nvidia.com/nemoclaw.sh | bash`
- 前置依赖：Node.js ≥22.16, npm ≥10, Docker ✅

## NemoClaw 安装注意事项（WSL）

- 需要 Docker Engine 运行中（`sudo systemctl start docker`）
- 需要用户在 docker 组（`sudo usermod -aG docker $USER` + `newgrp docker`）
- 沙箱镜像约 2.4GB，构建时需要足够内存（最低 8GB）
- Hermes 沙箱名默认 `hermes`，建议用 `my-hermes` 区分
- 端口：API 8642，Dashboard 9119（需 `NEMOCLAW_HERMES_DASHBOARD=1`）
