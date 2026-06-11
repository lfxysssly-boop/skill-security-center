# Hermes 源码修复记录

本文档记录在 Hermes Agent 中发现并修复的源码级问题。供未来会话参考，避免重复排查。

## 1. QQBot 审批按钮 DM 场景被拒绝

**文件:** `gateway/platforms/qqbot/adapter.py:1085`

**根因:** `build_session_key()` 为 QQBot DM 生成 `agent:main:qqbot:dm:<user_openid>`，但 `_is_authorized_interaction_for_session()` 只检查 `chat_type == "c2c"`，不识别 `"dm"`，导致 DM 场景永远返回 False。

**修复:** `if chat_type == "c2c":` → `if chat_type in {"c2c", "dm"}:`

**影响:** 所有 QQBot DM 场景的审批按钮点击都会被拒绝。Group 场景不受影响。

**状态:** 已修复（2026-05-28），等待下次 Hermes 更新合并。

## 2. 流中断检测阈值（Stale Stream Timeout）

**文件:** `agent/chat_completion_helpers.py:2149`

**配置:** 环境变量 `HERMES_STREAM_STALE_TIMEOUT`（默认 180.0 秒）

**说明:** 流式 API 调用超过此阈值未收到新 chunk 时，Agent 会终止连接并重试。小米 API 偶发长延迟，180s 可能不够。

**调整:** 在 `~/.hermes/.env` 中添加 `HERMES_STREAM_STALE_TIMEOUT=90` 可缩短检测时间。

**注意:** 大上下文（>50k tokens）会自动放大阈值到 240-300s，避免误杀正常思考。

## 3. 辅助服务 Provider 级联失败

**配置:** `~/.hermes/config.yaml` → `auxiliary.*.provider`

**问题:** 所有辅助服务（vision、compression、approval、title_generation）默认 `provider: auto`，会级联尝试 openrouter → nous → local。当只有小米 API key 时，级联全部失败。

**修复:** 将辅助服务 provider 显式设为 `xiaomi`：
```bash
hermes config set auxiliary.vision.provider xiaomi
hermes config set auxiliary.compression.provider xiaomi
hermes config set auxiliary.approval.provider xiaomi
hermes config set auxiliary.title_generation.provider xiaomi
```

## 4. 工具循环防护阈值

**配置:** `~/.hermes/config.yaml` → `tool_loop_guardrails`

**默认值:** same_tool_failure warn=3, hard_stop=8; exact_failure warn=2, hard_stop=5

**建议调紧:**
```bash
hermes config set tool_loop_guardrails.warn_after.same_tool_failure 2
hermes config set tool_loop_guardrails.hard_stop_after.same_tool_failure 4
hermes config set tool_loop_guardrails.hard_stop_after.exact_failure 3
```

## 5. 上下文压缩阈值

**配置:** `~/.hermes/config.yaml` → `compression.threshold`

**默认值:** 0.50（50%）

**建议:** 降到 0.35-0.40，更早触发压缩防止上下文膨胀导致 API 延迟增加。
