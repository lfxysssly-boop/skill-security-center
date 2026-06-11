# Agent Self-Diagnosis Recipes

当 Agent 自身出问题时的诊断流程和修复方法。

## 诊断流程

```
1. 确认症状（用户报告了什么？）
2. 检查 gateway 状态 → hermes gateway status
3. 检查日志 → ~/.hermes/logs/gateway.log + agent.log
4. 定位源码 → 找到报错相关的文件和行号
5. 理解架构 → 读源码理解调用链
6. 修复 → 改代码或配置
7. 验证 → 重启 gateway，确认修复生效
```

## 常见问题速查

### 1. API 不稳定（超时/流中断）

**症状：** 多次 400-478s 延迟，180s 流中断 → Broken pipe → 重试
**诊断：** `grep "stale\|timeout" ~/.hermes/logs/agent.log`
**修复：**
- `.env` 加 `HERMES_STREAM_STALE_TIMEOUT=90`（缩短检测阈值）
- `hermes config set agent.api_max_retries 2`（减少无效重试）
- 考虑切换到更稳定的 provider

### 2. 审批按钮被拒绝（QQBot）

**症状：** 用户点"允许"但日志显示 `Rejected unauthorized approval click`
**诊断：** `grep "Rejected" ~/.hermes/logs/gateway.log`
**根因：** session_key 中 chat_type 是 `"dm"`，但代码只检查 `"c2c"`
**修复：** 改 `gateway/platforms/qqbot/adapter.py:1085`

### 3. 上下文膨胀导致变慢

**症状：** 响应越来越慢，token 数持续增长
**诊断：** `/usage` 查看 token 使用量
**修复：**
- `hermes config set compression.threshold 0.4`（更早压缩）
- `/compress` 手动触发压缩

### 4. 辅助服务全部失效

**症状：** 审批/标题生成/压缩等辅助调用全部失败
**诊断：** 检查 `auxiliary.*` 配置
**修复：** 将辅助 provider 指向可用的服务
```bash
for s in vision web_extract compression approval title_generation; do
  hermes config set "auxiliary.$s.provider" <working_provider>
done
```

### 5. 工具执行死循环

**症状：** Agent 反复执行相同命令，不放弃
**诊断：** 检查 `tool_loop_guardrails` 配置
**修复：**
```bash
hermes config set tool_loop_guardrails.warn_after.same_tool_failure 2
hermes config set tool_loop_guardrails.hard_stop_after.same_tool_failure 4
```

## 关键源码位置

| 功能 | 文件 |
|------|------|
| 核心循环 | `run_agent.py` → `AIAgent.run_conversation()` |
| 工具调度 | `model_tools.py` → `handle_function_call()` |
| 审批流程 | `tools/approval.py` → `resolve_gateway_approval()` |
| QQBot 适配器 | `gateway/platforms/qqbot/adapter.py` |
| 流中断检测 | `agent/chat_completion_helpers.py:2149` |
| 上下文压缩 | `agent/` → `compressor` 模块 |
| 配置加载 | `hermes_cli/config.py` → `DEFAULT_CONFIG` |
| .env 加载 | `hermes_cli/env_loader.py` → `load_hermes_dotenv()` |

## 验证修复生效

源码修改后必须重启 gateway：
```bash
hermes gateway restart
```

验证方法：
1. 检查文件修改时间 < gateway 启动时间
2. 检查日志中无新的报错
3. 测试触发之前出问题的场景
