"""SSC 质量评分引擎 — 多维度 skill 质量评估.

评估维度：
- description (0-5)：触发条件 + 动作描述 + 长度
- structure (0-5)：标题层次 + 代码块 + 行数
- usage (0-5)：使用频率 + 查看频率 + patch 频率
- 总分 0-15 → 等级 A/B/C/D
"""

from __future__ import annotations

import re
from pathlib import Path

from ssc.models import SkillMeta, QualityGrade, QualityScore
from ssc.utils import get_logger

logger = get_logger("quality")

# ───────────────────── 评分函数 ─────────────────────

_TRIGGER_WORDS = frozenset({
    "when", "use", "trigger", "遇到", "使用", "触发", "需要", "should",
})

_ACTION_WORDS = frozenset({
    "how", "step", "步骤", "流程", "create", "generate",
    "分析", "检查", "生成", "build", "deploy",
})


def score_description(desc: str) -> tuple[int, list[str]]:
    """评估 description 质量 (0-5).

    Returns:
        (分数, 问题列表)
    """
    score = 0
    issues: list[str] = []

    if not desc or not desc.strip():
        return 0, ["description 为空"]

    if len(desc) > 20:
        score += 1
    else:
        issues.append("description 太短 (<20字符)")

    if len(desc) > 60:
        score += 1

    if len(desc) > 120:
        score += 1

    desc_lower = desc.lower()

    if any(w in desc_lower for w in _TRIGGER_WORDS):
        score += 1
    else:
        issues.append("缺少触发条件描述")

    if any(w in desc_lower for w in _ACTION_WORDS):
        score += 1
    else:
        issues.append("缺少动作描述")

    return min(score, 5), issues


def score_structure_from_text(text: str) -> int:
    """从 SKILL.md 文本评估结构完整度 (0-5)."""
    score = 0
    h2 = len(re.findall(r'^## ', text, re.MULTILINE))
    h3 = len(re.findall(r'^### ', text, re.MULTILINE))
    code_blocks = len(re.findall(r'```', text)) // 2
    lines = text.count('\n') + 1

    if h2 >= 2:
        score += 1
    if h2 >= 4:
        score += 1
    if h3 >= 3:
        score += 1
    if code_blocks >= 1:
        score += 1
    if lines >= 50:
        score += 1

    return min(score, 5)


def score_usage_data(use_count: int, view_count: int = 0, patch_count: int = 0) -> int:
    """评估使用价值 (0-5)."""
    score = 0
    if use_count > 0:
        score += 1
    if use_count >= 5:
        score += 1
    if use_count >= 20:
        score += 1
    if view_count > use_count:
        score += 1
    if patch_count > 5:
        score += 1
    return min(score, 5)


def evaluate_skill(skills_dir: Path, skill: SkillMeta) -> QualityScore:
    """评估单个 skill 的综合质量."""
    desc_score, _ = score_description(skill.description)
    usage_score = score_usage_data(skill.use_count, skill.view_count, skill.patch_count)

    # 尝试读取 SKILL.md 评估结构
    skill_md = skills_dir / skill.path
    struct_score = 0
    if skill_md.exists():
        try:
            text = skill_md.read_text("utf-8", errors="replace")
            struct_score = score_structure_from_text(text)
        except (OSError, PermissionError):
            pass

    return QualityScore(
        description=desc_score,
        structure=struct_score,
        usage=usage_score,
    )


def evaluate_all(skills_dir: Path, skills: list[SkillMeta]) -> list[dict]:
    """批量评估所有 skill.

    Returns:
        [{name, category, grade, total, description, structure, usage, issues, use_count}, ...]
    """
    results = []
    for s in skills:
        qs = evaluate_skill(skills_dir, s)
        results.append({
            "name": s.name,
            "category": s.category,
            "grade": qs.grade.value,
            "total": qs.total,
            "description": qs.description,
            "structure": qs.structure,
            "usage": qs.usage,
            "issues": qs.issues,
            "use_count": s.use_count,
            "path": s.path,
        })

    results.sort(key=lambda x: (-x["total"], -x["use_count"]))
    return results


def grade_distribution(evaluated: list[dict]) -> dict[str, int]:
    """统计质量等级分布."""
    dist = {"A": 0, "B": 0, "C": 0, "D": 0}
    for e in evaluated:
        dist[e["grade"]] = dist.get(e["grade"], 0) + 1
    return dist
