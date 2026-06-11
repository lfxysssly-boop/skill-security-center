"""SSC BM25 路由器 — 根据用户意图匹配最合适的 skill.

三层架构：粗召回(BM25) → 精排(多信号加权) → 兜底(不选比错选安全)
移植自 skill-router.py，适配 SSC 模型。
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from ssc.config import get_config
from ssc.models import SkillMeta, RouteResult
from ssc.utils import get_logger

logger = get_logger("router")


# ───────────────────── 反馈权重 ─────────────────────

def get_feedback_boosts(conn: Any = None, days: int = 7) -> dict[str, dict]:
    """查询 feedback 表，计算技能反馈权重.

    规则：7 天内 relevant >= 3 且 irrelevant 占比 < 20% 的技能获得 boost。

    Args:
        conn: SQLite 连接（可选，为 None 时跳过）
        days: 回溯天数

    Returns:
        {skill_name: {"boost": float, "reason": str, "relevant": int, "irrelevant": int}}
    """
    if conn is None:
        return {}

    import time as _time
    cutoff = _time.time() - (days * 86400)

    try:
        rows = conn.execute(
            """SELECT skill_name, verdict, COUNT(*) as cnt
               FROM feedback WHERE created_at > ?
               GROUP BY skill_name, verdict""",
            (cutoff,),
        ).fetchall()
    except Exception:
        return {}  # feedback 表可能不存在

    # 聚合每个 skill 的 relevant/irrelevant 计数
    stats: dict[str, dict[str, int]] = {}
    for skill_name, verdict, cnt in rows:
        if skill_name not in stats:
            stats[skill_name] = {"relevant": 0, "irrelevant": 0}
        stats[skill_name][verdict] = cnt

    boosts: dict[str, dict] = {}
    for name, s in stats.items():
        total = s["relevant"] + s["irrelevant"]
        if total == 0:
            continue
        irrelevant_ratio = s["irrelevant"] / total

        if s["relevant"] >= 3 and irrelevant_ratio < 0.2:
            # Boost 幅度：relevant 越多 boost 越大，上限 +50%
            boost = min(s["relevant"] * 0.05, 0.5)
            boosts[name] = {
                "boost": boost,
                "reason": f"feedback_boost:+{boost:.0%} (relevant={s['relevant']}, irrel_ratio={irrelevant_ratio:.0%})",
                "relevant": s["relevant"],
                "irrelevant": s["irrelevant"],
            }

    return boosts


def get_feedback_stats(conn: Any = None, days: int = 30) -> dict:
    """获取反馈统计摘要.

    Returns:
        {total, relevant, irrelevant, top_relevant: [...], controversial: [...]}
    """
    if conn is None:
        return {"total": 0}

    import time as _time
    cutoff = _time.time() - (days * 86400)

    try:
        rows = conn.execute(
            """SELECT skill_name, verdict, COUNT(*) as cnt
               FROM feedback WHERE created_at > ?
               GROUP BY skill_name, verdict
               ORDER BY cnt DESC""",
            (cutoff,),
        ).fetchall()
    except Exception:
        return {"total": 0}

    stats: dict[str, dict[str, int]] = {}
    total = 0
    for skill_name, verdict, cnt in rows:
        if skill_name not in stats:
            stats[skill_name] = {"relevant": 0, "irrelevant": 0}
        stats[skill_name][verdict] = cnt
        total += cnt

    # Top relevant
    top_relevant = sorted(
        [(n, s["relevant"]) for n, s in stats.items() if s["relevant"] > 0],
        key=lambda x: -x[1],
    )[:5]

    # 高争议（相关/不相关比例接近 1:1，且总数 >= 4）
    controversial = []
    for n, s in stats.items():
        total_n = s["relevant"] + s["irrelevant"]
        if total_n >= 4:
            ratio = min(s["relevant"], s["irrelevant"]) / max(s["relevant"], s["irrelevant"], 1)
            if ratio > 0.4:  # 接近 1:1
                controversial.append((n, s["relevant"], s["irrelevant"]))

    return {
        "total": total,
        "relevant": sum(s["relevant"] for s in stats.values()),
        "irrelevant": sum(s["irrelevant"] for s in stats.values()),
        "top_relevant": top_relevant,
        "controversial": controversial,
    }


def tokenize(text: str) -> list[str]:
    """中英文混合分词."""
    text = text.lower()
    # 中文字符
    cn_chars = [c for c in text if '\u4e00' <= c <= '\u9fff']
    # 英文单词
    en_words = re.findall(r'[a-z][a-z0-9_-]+', text)
    # 中文二元组
    cn_bigrams = (
        [cn_chars[i] + cn_chars[i + 1] for i in range(len(cn_chars) - 1)]
        if len(cn_chars) > 1
        else cn_chars
    )
    return en_words + cn_chars + cn_bigrams


def bm25_score(
    query_tokens: list[str],
    doc_tokens: list[str],
    corpus_size: int = 571,
    avg_dl: float = 10.0,
    k1: float = 1.5,
    b: float = 0.75,
) -> float:
    """BM25 评分.

    Args:
        query_tokens: 查询分词结果.
        doc_tokens: 文档分词结果.
        corpus_size: 语料库大小（用于 IDF 计算）.
        avg_dl: 平均文档长度.
        k1: 词频饱和参数.
        b: 文档长度归一化参数.

    Returns:
        BM25 相关性分数.
    """
    if not doc_tokens:
        return 0.0
    doc_counter = Counter(doc_tokens)
    doc_len = len(doc_tokens)
    score = 0.0
    for qt in set(query_tokens):
        tf = doc_counter.get(qt, 0)
        if tf == 0:
            continue
        idf = math.log(1 + (corpus_size - tf + 0.5) / (tf + 0.5))
        tf_norm = (tf * (k1 + 1)) / (tf + k1 * (1 - b + b * doc_len / avg_dl))
        score += idf * tf_norm
    return score


def route(
    query: str,
    skills: list[SkillMeta],
    top_k: int | None = None,
    threshold: float | None = None,
    feedback_boosts: dict[str, dict] | None = None,
) -> list[RouteResult]:
    """路由主函数 — 粗召回(BM25) → 精排(多信号加权+反馈权重) → 兜底.

    Args:
        query: 用户查询文本.
        skills: skill 元数据列表.
        top_k: 返回结果数量上限.
        threshold: 最低分数阈值（低于此值返回 no match）.
        feedback_boosts: 反馈权重字典（由 get_feedback_boosts 生成）.

    Returns:
        匹配结果列表（按分数降序），首项可能为 (no match).
    """
    cfg = get_config()
    if top_k is None:
        top_k = cfg.route_top_k
    if threshold is None:
        threshold = cfg.route_threshold

    corpus_size = len(skills) or 571
    query_tokens = tokenize(query)
    query_lower = query.lower()

    candidates: list[RouteResult] = []

    for s in skills:
        score = 0.0
        reasons: list[str] = []

        # ── 粗召回：BM25 ──

        # 1. name 匹配（权重 3x）
        name_tokens = tokenize(s.name)
        name_score = bm25_score(query_tokens, name_tokens, corpus_size,
                                k1=cfg.bm25_k1, b=cfg.bm25_b) * 3.0
        if name_score > 0:
            score += name_score
            reasons.append(f"name:{name_score:.1f}")

        # 2. description 匹配（权重 2x）
        desc_tokens = tokenize(s.description)
        desc_score = bm25_score(query_tokens, desc_tokens, corpus_size,
                                k1=cfg.bm25_k1, b=cfg.bm25_b) * 2.0
        if desc_score > 0:
            score += desc_score
            reasons.append(f"desc:{desc_score:.1f}")

        # 3. triggers 精确匹配（权重 5x，人工标注最有价值）
        trigger_hits = 0.0
        # 从 tags 中提取 triggers
        for tag in s.tags:
            tag_lower = tag.lower()
            if tag_lower in query_lower or query_lower in tag_lower:
                trigger_hits += 1.0
            else:
                tag_tokens = tokenize(tag)
                overlap = len(set(query_tokens) & set(tag_tokens))
                if overlap >= 2:
                    trigger_hits += 0.5

        if trigger_hits > 0:
            trigger_score = trigger_hits * 5.0
            score += trigger_score
            reasons.append(f"trigger:{trigger_score:.1f}")

        # 4. category 匹配（权重 1x）
        cat_tokens = tokenize(s.category)
        cat_score = bm25_score(query_tokens, cat_tokens, corpus_size,
                               k1=cfg.bm25_k1, b=cfg.bm25_b) * 1.0
        if cat_score > 0:
            score += cat_score
            reasons.append(f"cat:{cat_score:.1f}")

        # ── 精排：多信号加权 ──

        # 使用频率加成
        if s.use_count > 0:
            usage_bonus = min(s.use_count * 0.1, 2.0)
            score += usage_bonus
            reasons.append(f"use:{usage_bonus:.1f}")

        # description 质量加成
        if s.desc_quality >= 4:
            score += 0.5
            reasons.append("quality:+0.5")

        # 高风险操作惩罚
        if s.freedom == "low":
            score *= 0.8
            reasons.append("low_freedom:-20%")

        # ── 反馈权重加成 ──
        boost_reason = ""
        if feedback_boosts and s.name in feedback_boosts:
            fb = feedback_boosts[s.name]
            boost_pct = fb["boost"]
            score *= (1 + boost_pct)
            boost_reason = fb["reason"]
            reasons.append(f"feedback:+{boost_pct:.0%}")

        if score > 0:
            candidates.append(RouteResult(
                name=s.name,
                score=round(score, 2),
                reasons=reasons,
                freedom=s.freedom,
                use_count=s.use_count,
                description=s.description[:100],
                category=s.category,
                path=s.path,
                boost_reason=boost_reason,
            ))

    # 排序
    candidates.sort(key=lambda x: -x.score)

    # 兜底：最高分低于阈值
    if candidates and candidates[0].score < threshold:
        logger.info(f"无匹配: 最高分 {candidates[0].score:.1f} < 阈值 {threshold}")
        return [RouteResult(
            name="(no match)",
            score=0.0,
            reasons=[f"最高分 {candidates[0].score:.1f} < 阈值 {threshold}"],
            freedom="N/A",
        )]

    return candidates[:top_k]


def route_interactive(query: str, skills: list[SkillMeta]) -> str:
    """交互式路由：返回格式化的匹配结果字符串."""
    results = route(query, skills)
    lines = [f'🔍 "{query}"', "-" * 60]

    if results and results[0].name == "(no match)":
        lines.append("⚠️  无匹配 skill，走默认流程")
        if results[0].reasons:
            lines.append(f"   {results[0].reasons[0]}")
    else:
        for i, r in enumerate(results):
            marker = "→" if i == 0 else " "
            lines.append(
                f"{marker} [{i + 1}] {r.name:<35} "
                f"score={r.score:<6} freedom={r.freedom}"
            )
            lines.append(f"     {r.description[:80]}")
            lines.append(f"     信号: {', '.join(r.reasons)}")

    return "\n".join(lines)
