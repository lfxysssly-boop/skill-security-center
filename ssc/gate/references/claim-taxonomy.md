# 声称分类体系：指令 / 外部 / 核心三通道

## 设计背景

v5.1 之前，一致性检查把所有"未匹配代码"的声称一律标为"未验证（可能夸大）"。但实际上：

1. **指令类声称**（如"如果某句话没有被标记问题，不要改它"）是给 AI 的行为约束，不是代码功能
2. **外部依赖声称**（如"Run skills ($B skill run)"）描述的是外部 CLI 工具操作，不是 skill 自身的代码
3. **核心功能声称**（如"支持 PDF 导出"）才是真正的代码功能声明

把指令和外部依赖标为"未验证"会产生大量噪声，掩盖真正的问题。

## 三通道分类

### 通道 1：指令（instruction）

**触发条件：**
- 以"如果…不要…"、"例如…"、"请…"、"注意…"、"不要…"开头
- 包含关键词：prompt、指令、约束、规则、原则、要求、规范
- 语义相似度 < 0.15（极低 = 很可能是人给 AI 的指令）

**处理方式：**
- 标记 `[指令]` 前缀
- 不计入"未验证"计数
- 在报告中单独分组输出

**示例：**
- "如果某句话没有被标记问题，不要改它" → [指令]
- "原文的词汇选择往往是经过系统验证的" → 保留为未验证（无指令前缀）
- "例如：原文 'insignificant green patches' 比改写 'small green parks' 得分更高" → [指令]

### 通道 2：外部依赖（external）

**触发条件：**
- 包含环境变量命令：`$B xxx`、`$EDITOR`、`$SHELL`
- 包含路由/API 路径：`/scrape`、`/results`
- 描述外部工具调用：`xxx command`、`xxx tool`

**处理方式：**
- 标记 `[外部:类型]` 前缀（env_var / route / tool / env_exec）
- 不计入"未验证"计数
- 归入身份证 `external_dependencies` 字段

**示例：**
- "Codify match-path /scrape results" → [外部:route]
- "Run skills ($B skill run)" → [外部:env_var]
- "Edit existing skills ($EDITOR + the skill dir)" → [外部:env_var]

### 通道 3：核心功能（core）

不匹配指令或外部模式的声称，进入正常的关键词匹配 + 语义对齐流程。

## 验证结果

| Skill | 原始未验证 | 修复后未验证 | 指令 | 外部 |
|-------|-----------|-------------|------|------|
| pigai-essay | 3 | 1 | 2 | 0 |
| gstack-skillify | 5 | 0 | 0 | 5 |

## 实现位置

- 检测函数：`consistency_checker.py` → `_is_instruction_claim()` / `_detect_external_dep()`
- 分类逻辑：`check_consistency()` 中声称分类循环的前两个分支
- 报告输出：`format_consistency_report()` 中的 📝 和 🔗 分组
