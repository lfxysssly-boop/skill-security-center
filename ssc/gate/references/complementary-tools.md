# 互补安全工具对比

## NVIDIA NemoClaw vs security-skill-gate

**NemoClaw** (https://github.com/NVIDIA/NemoClaw) 是 NVIDIA 开源的 AI agent 沙箱运行时参考栈，20k+ stars，Apache 2.0，alpha 阶段。

| 维度 | NemoClaw | security-skill-gate |
|------|----------|---------------------|
| 防护层 | **运行时** — agent 执行时隔离 | **安装前** — skill 导入时扫描 |
| 核心能力 | OpenShell 容器沙箱、网络策略(egress)、硬化蓝图、推理路由 | 正则SAST + Bandit AST + CodeQL + 供应链 + YARA + 语义对齐 |
| 保护对象 | 整个 agent 进程（文件系统、网络、进程限制） | 单个 skill 的代码文件 |
| 检测方式 | 运行时行为约束（不允许访问什么） | 静态代码分析（代码里有什么危险） |
| 支持 agent | OpenClaw（默认）、Hermes | 任何 Hermes skill |
| 硬件要求 | NVIDIA GPU（推理路由） | 无（纯 CPU） |
| 状态 | Alpha（2026-03 创建） | v5.4.4（2026-05，成熟） |

### 互补关系

```
Skill 来源 → [security-skill-gate 扫描] → 通过 → 安装到 Hermes
                                                    ↓
                                    [NemoClaw 沙箱运行] → 隔离执行
```

- NemoClaw **不扫描代码**，它假设代码已装好，只管运行时隔离
- security-skill-gate **不隔离运行时**，只管安装前代码审计
- 两者叠加 = 纵深防御（defense in depth）

### NemoClaw 关键安全特性

- **OpenShell 沙箱**：容器化 agent 进程，capability drops，进程限制
- **网络策略**：egress control，operator approval flow，静态/动态策略
- **硬化蓝图**：sandbox hardening（容器安全措施）
- **推理路由**：managed inference（不直接暴露 API key 给 agent）
- **生命周期管理**：通过 CLI 管理 agent 的启动/停止/监控

### 何时推荐 NemoClaw

- 用户有 NVIDIA GPU 硬件
- 需要运行时隔离（不信任已安装的 skill 的行为）
- 需要网络策略控制（限制 agent 的网络访问）
- 使用 OpenClaw 或 Hermes 作为主力 agent

### 何时 security-skill-gate 足够

- 无 GPU 或不想引入容器依赖
- 只需要安装前的安全检查
- 需要供应链审计（npm/pip 恶意包检测）
- 需要代码级漏洞分析（CodeQL、Semgrep）

## 与 Hermes 内置安全的关系

| 内置机制 | 本 skill 定位 | NemoClaw 定位 |
|----------|--------------|---------------|
| `security.tirith_enabled` | Tirith 是运行时审计，本 skill 是**安装前**门控 | NemoClaw 是**运行时沙箱** |
| `security.redact_secrets` | Redaction 是**输出脱敏**，本 skill 是**输入扫描** | NemoClaw 不涉及 |
| `approvals.mode` | 审批是**执行时**拦截，本 skill 是**安装时**拦截 | NemoClaw 在沙箱层拦截 |
| `curator` | Curator 管理 skill 生命周期，本 skill 管理**安全**生命周期 | NemoClaw 管理**运行时**生命周期 |
