# v4.0 Testing Findings & v4.1 Fixes

## Test Subject: creditwhere (Pure Prompt Skill)

**Source:** https://github.com/cxyxharry/creditwhere-skill
**Type:** Pure Markdown prompt skill — no .py/.js/.sh files, only SKILL.md + prompt templates
**Purpose:** Git repository contribution quality analysis (not just commit counts)

### v4.0 Results (Before Fixes)

| Metric | Value | Problem |
|--------|-------|---------|
| `files_analyzed` | 0 | No code files → function extractor returns nothing |
| `verified_functions` | **0** | Core field is empty — identity card is a "criminal record" not a "resume" |
| `usage` | "需人工填写" | SKILL.md has triggers in frontmatter but extractor doesn't look there |
| `consistency` | "ℹ️ 未声明功能列表" | "What this skill does" and "Operating Principles" not recognized |
| `category` | "devops" | Git keyword matched devops before code category |
| `version` | "unknown" | No way to distinguish "unknown" from "field missing" |

### v4.1 Results (After Fixes)

| Metric | Before | After | Fix |
|--------|--------|-------|-----|
| `verified_functions` | 0 | **23** | P0: SKILL.md structured parsing |
| `usage` | "需人工填写" | **"触发词: creditwhere"** | P1: frontmatter triggers fallback |
| `consistency` | "未声明功能列表" | **"17 个声称未验证"** | P1: expanded title keywords |
| `version_missing` | N/A | **true** | P2: explicit missing marker |
| `is_prompt_only` | N/A | **true** | P0: pure document detection |

### v4.1 Verified Functions (23 items)

**Operating Principles (11):**
1. Every conclusion must cite evidence
2. If evidence is incomplete, use cautious language
3. Analyze one author at a time
4. Prefer representative commits over full-history dumps
5. Treat commit count as context, not final answer
6. Exclude generated/vendored paths by default
7. Always end with limitations section
8. node_modules/ (noise — should be filtered in v4.2)
9. vendor/ (noise)
10. dist/ (noise)
11. *.lock (noise)

**Workflow Capabilities (6):**
1. Use agent's terminal to gather Git evidence
2. Use model reasoning for all judgments
3. Produce structured report with evidence annotations
4. (Negative) Invent rules engine
5. (Negative) Call external APIs
6. (Negative) Output unsupported judgments

**Triggers (6):**
creditwhere, 评估贡献, 谁贡献最多, 分析仓库贡献, analyze contributions, who contributed most

### Remaining Noise in v4.1

Items 8-11 (node_modules/, vendor/, dist/, *.lock) are default exclusions listed under "Operating Principles", not actual principles. They're extracted as principles because they appear as list items in that section. This is a v4.2 cleanup item.

## Test Subject: garch-skill-creator (Code-Based Skill)

**Source:** https://github.com/GARCH-QUANT/garch-skill-creator
**Type:** Python code skill — 3 scripts (init_skill.py 13KB, package_skill.py 3KB, quick_validate.py 3KB)
**Purpose:** Hermes skill scaffolding tool (create, package, validate)

### Results

| Metric | Value | Notes |
|--------|-------|-------|
| `files_analyzed` | 3 | All .py files correctly identified |
| `is_prompt_only` | false | Correct — has code |
| `verified_functions` | 12 | 9 code functions + 3 doc capabilities |
| `functions` | 9 | With docstrings extracted |
| `cli_entries` | 3 | Each script has `if __name__ == "__main__"` |
| `external_calls` | 0 | Pure file operations, no subprocess/requests |
| `consistency` | 🟠 3 needs_review | "See FORMS.md" partially matches |
| `unmentioned` | 3 | `normalize_skill_name`, `title_case_skill_name`, `package_skill` |

### Key Observation

The 3 "unmentioned" functions are real — they're internal utility functions not documented in README. The noise filter correctly excluded `get_*`/`set_*` patterns but kept these because they have business-semantic names (`normalize`, `title_case`, `package`). This is the correct behavior — these are flagged for human review, not automatically dismissed.

## Lessons Learned

1. **Pure prompt skills need SKILL.md parsing, not just code analysis.** The "brain" of a prompt skill is in its structured sections (Workflow, Operating Principles), not in code files.

2. **`total_claims == 0` must short-circuit.** Without this, every public function becomes "unmentioned" — 143 false positives that destroy report credibility.

3. **Noise prefix filtering is essential.** Without NOISE_PREFIXES, internal helpers like `format_date`, `get_stats`, `on_modified` flood the "unmentioned" list. 27 prefixes cover 80%+ of noise in real skills.

4. **Usage extraction needs multiple fallback strategies.** SKILL.md → frontmatter triggers → first code block. Single-strategy extraction misses too much.

5. **Category auto-detection needs priority ordering.** Without priority, "git" keyword matches devops before code, misclassifying code review tools.

6. **`version_missing` must be explicit.** "unknown" is ambiguous — it could mean "version not set" or "version exists but couldn't be read". An explicit boolean resolves this.

## v4.2 Candidates

Based on testing:
- Filter "default exclusion" patterns (node_modules/, vendor/, etc.) from Operating Principles extraction
- Smarter consistency verdict for pure prompt skills ("ℹ️ 纯文档型，无法代码级对比" instead of "⚠️ 未验证")
- Category classification refinement (keyword weights, not just priority order)
- `usage` extraction from README as tertiary fallback
