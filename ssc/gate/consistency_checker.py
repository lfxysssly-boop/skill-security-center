#!/usr/bin/env python3
"""
Consistency Checker — 功能一致性检查
对比 SKILL.md 声称的功能 vs 代码实际实现的功能。

匹配策略：
  第一层：关键词模糊匹配（编辑距离≤2 或子串包含）
  第二层：语义对齐（sentence-transformers 余弦相似度）

不使用 LLM，不执行代码。

用法:
  python3 consistency_checker.py <skill目录>    # 检查并输出报告
"""

import re
import json
import sys
from pathlib import Path
from typing import Optional

# ─── 配置 ────────────────────────────────────────────────────────
_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)
try:
    from .shared_config import NOISE_PREFIXES, NOISE_CLASS_PREFIXES
except ImportError:
    from shared_config import NOISE_PREFIXES, NOISE_CLASS_PREFIXES

# ─── SKILL.md 功能提取 ──────────────────────────────────────────

def extract_claims_from_skill_md(skill_dir: Path) -> dict:
    """从 SKILL.md 中提取声称的功能列表"""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return {
            "exists": False,
            "claimed_features": [],
            "usage_commands": [],
            "raw_sections": [],
        }

    content = skill_md.read_text(encoding="utf-8", errors="ignore")

    result = {
        "exists": True,
        "claimed_features": [],
        "usage_commands": [],
        "raw_sections": [],
    }

    # 提取功能描述段落
    # 扩展关键词：覆盖各种写法的功能声明标题
    feature_sections = _extract_sections(
        content,
        ["功能", "features", "能力", "支持", "what it does", "what this skill does",
         "capabilities", "overview", "workflow", "工作流程", "工作原理",
         "operating principles", "原则", "约束",
         "how it works", "功能特性", "分析流程", "输出要求"]
    )
    result["raw_sections"].extend(feature_sections)

    # 从功能段落中提取列表项作为声称的功能
    for section_text in feature_sections:
        items = re.findall(r'^\s*[-*]\s+(.+)$', section_text, re.MULTILINE)
        for item in items:
            cleaned = re.sub(r'`([^`]+)`', r'\1', item)
            cleaned = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', cleaned)
            cleaned = re.sub(r'[*_]{1,2}([^*_]+)[*_]{1,2}', r'\1', cleaned)
            cleaned = cleaned.strip()
            if len(cleaned) > 3:
                result["claimed_features"].append(cleaned)

    # 提取使用示例中的命令
    usage_sections = _extract_sections(
        content,
        ["用法", "usage", "使用", "how to use", "getting started", "quick start",
         "安装", "triggers", "触发", "setup", "安装与配置"]
    )
    for section_text in usage_sections:
        code_blocks = re.findall(r'```(?:bash|sh|shell|zsh)?\n(.*?)```', section_text, re.DOTALL)
        for block in code_blocks:
            for line in block.strip().split("\n"):
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith("$"):
                    result["usage_commands"].append(line)

    return result


def _extract_sections(content: str, keywords: list) -> list:
    """从 Markdown 中提取标题匹配关键词的段落内容"""
    sections = []
    lines = content.split("\n")
    in_section = False
    current_section = []
    current_level = 0

    for line in lines:
        m = re.match(r'^(#{1,6})\s+(.+)$', line)
        if m:
            if in_section and current_section:
                sections.append("\n".join(current_section))

            level = len(m.group(1))
            title = m.group(2).lower().strip()

            in_section = any(kw in title for kw in keywords)
            current_section = [line] if in_section else []
            current_level = level if in_section else 0
            continue

        if in_section:
            m2 = re.match(r'^(#{1,6})\s+', line)
            if m2:
                new_level = len(m2.group(1))
                if new_level <= current_level:
                    sections.append("\n".join(current_section))
                    in_section = False
                    current_section = []
                    continue

            current_section.append(line)

    if in_section and current_section:
        sections.append("\n".join(current_section))

    return sections


# ─── 关键词匹配 ─────────────────────────────────────────────────

def extract_keywords(text: str) -> set:
    """从文本中提取关键词（中英文名词和动词）"""
    keywords = set()

    _STOP_WORDS = {
        "the", "a", "an", "is", "are", "was", "were", "be", "been", "being",
        "have", "has", "had", "do", "does", "did", "will", "would", "could",
        "should", "may", "might", "can", "shall", "must", "need",
        "this", "that", "these", "those", "it", "its",
        "and", "or", "not", "no", "nor", "but", "if", "then", "else",
        "for", "in", "on", "at", "to", "from", "by", "with", "of",
        "as", "so", "such", "than", "too", "very",
        "you", "your", "we", "our", "they", "their",
        "all", "each", "every", "both", "few", "more", "most", "other",
        "some", "any", "none", "only", "own", "same",
        "what", "which", "who", "whom", "when", "where", "how", "why",
        "also", "just", "about", "into", "through", "during", "before",
        "after", "above", "below", "between", "under", "again",
        "here", "there", "now", "then", "once",
        "support", "using", "used", "use", "based",
    }

    for word in re.findall(r'[a-zA-Z]{2,}', text):
        lower = word.lower()
        if lower not in _STOP_WORDS:
            keywords.add(lower)

    for segment in re.findall(r'[\u4e00-\u9fff]{2,}', text):
        keywords.add(segment)

    return keywords


def _edit_distance(s1: str, s2: str) -> int:
    """计算编辑距离（Levenshtein）"""
    if len(s1) < len(s2):
        return _edit_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row

    return prev_row[-1]


def keyword_matches(keyword: str, candidate: str) -> bool:
    """检查关键词是否与候选词匹配"""
    keyword_lower = keyword.lower()
    candidate_lower = candidate.lower()

    if keyword_lower in candidate_lower or candidate_lower in keyword_lower:
        return True

    if abs(len(keyword_lower) - len(candidate_lower)) <= max(len(keyword_lower), len(candidate_lower)) * 0.5:
        if _edit_distance(keyword_lower, candidate_lower) <= 2:
            return True

    return False


# ─── 一致性检查 ─────────────────────────────────────────────────

# ─── 指令/外部命令检测 ─────────────────────────────────────────

_INSTRUCTION_PATTERNS = [
    re.compile(r'^如果.{0,20}(不要|别|不)'),
    re.compile(r'^(例如|比如|举个?例)'),
    re.compile(r'^(请|务必|必须|应当)'),
    re.compile(r'^(注意|提醒|警告|切记)'),
    re.compile(r'^(不要|别|禁止|严禁)'),
    re.compile(r'(prompt|指令|约束|规则|原则|要求|规范)', re.IGNORECASE),
]

_EXTERNAL_PATTERNS = [
    (re.compile(r'\$[A-Z_]+\s+\w'), "env_var"),       # $B xxx, $EDITOR xxx
    (re.compile(r'(?<!\w)/\w{2,}(?!\w)'), "route"),     # /scrape, /results
    (re.compile(r'\b\w+\s+(command|tool|cli|util)\b', re.IGNORECASE), "tool"),
    (re.compile(r'(?:run|call|invoke|execute)\s+\$\w+', re.IGNORECASE), "env_exec"),
]


def _is_instruction_claim(claim: str) -> bool:
    """判断声称是否为 prompt 指令/约束（非代码功能）"""
    return any(p.search(claim) for p in _INSTRUCTION_PATTERNS)


def _detect_external_dep(claim: str) -> str:
    """检测声称是否描述外部命令/工具，返回类型或空串"""
    for pattern, ext_type in _EXTERNAL_PATTERNS:
        if pattern.search(claim):
            return ext_type
    return ""


def check_consistency(skill_dir: Path, function_analysis: Optional[dict] = None) -> dict:
    """检查 SKILL.md 声称 vs 代码实际实现的一致性"""
    if function_analysis is None:
        from function_extractor import extract_skill_functions
        function_analysis = extract_skill_functions(skill_dir)

    md_claims = extract_claims_from_skill_md(skill_dir)

    # 构建代码关键词集合
    code_keywords = set()

    for fi in function_analysis.get("file_details", []):
        for f in fi.get("functions", []):
            name = f["name"]
            for word in re.split(r'[_\s]+', name):
                code_keywords.add(word.lower())
            for word in re.findall(r'[a-z]+|[A-Z][a-z]*', name):
                code_keywords.add(word.lower())
            if f.get("docstring"):
                code_keywords.update(extract_keywords(f["docstring"]))

    for fi in function_analysis.get("file_details", []):
        for c in fi.get("classes", []):
            for word in re.findall(r'[a-z]+|[A-Z][a-z]*', c["name"]):
                code_keywords.add(word.lower())
            if c.get("docstring"):
                code_keywords.update(extract_keywords(c["docstring"]))

    for fi in function_analysis.get("file_details", []):
        fname = fi.get("file", "")
        stem = Path(fname).stem
        for word in re.split(r'[_\s\-]+', stem):
            code_keywords.add(word.lower())

    for imp in function_analysis.get("imports", []):
        for word in imp.split("."):
            code_keywords.add(word.lower())

    for call in function_analysis.get("external_calls", []):
        if call.get("command"):
            for word in re.split(r'[\s/]+', call["command"]):
                code_keywords.add(word.lower())

    for dep in function_analysis.get("dependencies", []):
        name = dep.split(":")[-1] if ":" in dep else dep
        code_keywords.add(name.lower())

    # 检查每个声称的功能
    verified = []
    unverified = []
    needs_review = []

    # 如果 SKILL.md 没有功能列表，跳过一致性比对
    if not md_claims["claimed_features"]:
        report = {
            "skill_dir": str(skill_dir),
            "skill_name": skill_dir.name,
            "md_claims": {
                "total_claims": 0,
                "features": [],
            },
            "code_analysis": {
                "functions": function_analysis.get("summary", {}).get("functions", 0),
                "classes": function_analysis.get("summary", {}).get("classes", 0),
                "external_calls": function_analysis.get("summary", {}).get("external_calls", 0),
            },
            "consistency": {
                "verified": [],
                "unverified": [],
                "needs_review": [],
                "unmentioned": [],
            },
            "scores": {
                "verified_count": 0,
                "unverified_count": 0,
                "needs_review_count": 0,
                "unmentioned_count": 0,
                "total_claims": 0,
            },
            "usage_commands": md_claims["usage_commands"],
            "verdict": "ℹ️ SKILL.md 未声明功能列表，无法进行一致性检查",
        }
        return report

    # ─── 尝试加载语义对齐模块（可选） ──────────────────────────────
    _semantic_available = False
    _semantic_align = None
    try:
        from semantic_aligner import batch_align
        _semantic_align = batch_align
        # 快速探测模型是否可用
        from semantic_aligner import _get_model
        if _get_model() is not None:
            _semantic_available = True
    except Exception:
        pass

    # ─── 收集需要语义回退的声称 ──────────────────────────────────
    keyword_verified = []
    keyword_needs_review = []
    keyword_unverified = []
    instruction_claims = []
    external_deps = []
    code_desc_list = []

    # 构建代码描述列表（用于语义匹配）
    for fi in function_analysis.get("file_details", []):
        for f in fi.get("functions", []):
            desc = f["name"]
            if f.get("docstring"):
                desc += ": " + f["docstring"][:200]
            code_desc_list.append(desc)
        for c in fi.get("classes", []):
            desc = c["name"]
            if c.get("docstring"):
                desc += ": " + c["docstring"][:200]
            code_desc_list.append(desc)

    for claim in md_claims["claimed_features"]:
        # ── B: 指令/约束标记 ──
        if _is_instruction_claim(claim):
            instruction_claims.append({
                "claim": claim,
                "match_method": "instruction",
            })
            continue
        # ── C: 外部命令标记 ──
        ext = _detect_external_dep(claim)
        if ext:
            external_deps.append({
                "claim": claim,
                "external_type": ext,
                "match_method": "external",
            })
            continue

        claim_keywords = extract_keywords(claim)
        if not claim_keywords:
            continue

        matched_keywords = 0
        matched_details = []

        for ck in claim_keywords:
            for code_kw in code_keywords:
                if keyword_matches(ck, code_kw):
                    matched_keywords += 1
                    matched_details.append(f"{ck} ≈ {code_kw}")
                    break

        match_ratio = matched_keywords / len(claim_keywords) if claim_keywords else 0

        if match_ratio >= 0.5:
            keyword_verified.append({
                "claim": claim,
                "match_ratio": round(match_ratio, 2),
                "matched_keywords": matched_details[:5],
                "match_method": "keyword",
            })
        elif match_ratio > 0:
            keyword_needs_review.append({
                "claim": claim,
                "match_ratio": round(match_ratio, 2),
                "matched_keywords": matched_details[:5],
                "match_method": "keyword",
            })
        else:
            keyword_unverified.append({
                "claim": claim,
                "match_ratio": 0,
                "match_method": "keyword",
            })

    # ─── 语义对齐回退 ─────────────────────────────────────────
    if _semantic_available and code_desc_list:
        uncertain_claims = [item["claim"] for item in keyword_unverified + keyword_needs_review]
        if uncertain_claims:
            try:
                semantic_result = batch_align(uncertain_claims, code_desc_list)
                s_idx = 0
                for item in keyword_unverified:
                    if s_idx < len(semantic_result.get("results", [])):
                        sr = semantic_result["results"][s_idx]
                        sim = sr.get("similarity", 0)
                        item["semantic_similarity"] = sim
                        item["semantic_verdict"] = sr.get("verdict", "unknown")
                        if sim >= 0.7:
                            item["match_method"] = "semantic_upgrade"
                        elif sim <= 0.3:
                            item["match_method"] = "semantic_confirm"
                        else:
                            item["match_method"] = "semantic_uncertain"
                    s_idx += 1
                for item in keyword_needs_review:
                    if s_idx < len(semantic_result.get("results", [])):
                        sr = semantic_result["results"][s_idx]
                        sim = sr.get("similarity", 0)
                        item["semantic_similarity"] = sim
                        item["semantic_verdict"] = sr.get("verdict", "unknown")
                        if sim >= 0.7:
                            item["match_method"] = "semantic_upgrade"
                        elif sim <= 0.3:
                            item["match_method"] = "semantic_demote"
                    s_idx += 1
            except Exception:
                pass  # 语义对齐失败，保持关键词结果

    # 重建三分类列表（语义回退可能改变了 match_method）
    # 所有来源合并
    all_items = keyword_verified + keyword_needs_review + keyword_unverified
    verified = []
    needs_review = []
    unverified = []
    for item in all_items:
        method = item.get("match_method", "keyword")
        if method in ("semantic_upgrade",) or (method == "keyword" and item in keyword_verified):
            verified.append(item)
        elif method in ("semantic_confirm", "semantic_demote",) or (method == "keyword" and item in keyword_unverified):
            unverified.append(item)
        else:
            # keyword + partial match, or semantic_uncertain
            needs_review.append(item)

    # 检查未提及的代码能力
    code_capabilities = set()
    for fi in function_analysis.get("file_details", []):
        for f in fi.get("functions", []):
            if f.get("is_public", True):
                code_capabilities.add(f["name"])
        for c in fi.get("classes", []):
            code_capabilities.add(c["name"])

    all_claim_keywords = set()
    for claim in md_claims["claimed_features"]:
        all_claim_keywords.update(extract_keywords(claim))

    unmentioned = []
    for cap in code_capabilities:
        # 噪声过滤：跳过通用前缀的函数名和类名
        cap_lower = cap.lower()
        if any(cap_lower.startswith(p) for p in NOISE_PREFIXES):
            continue
        if any(cap.startswith(p) for p in NOISE_CLASS_PREFIXES):
            continue

        cap_words = set(re.findall(r'[a-z]+|[A-Z][a-z]*', cap))
        cap_words = {w.lower() for w in cap_words}
        overlap = cap_words & all_claim_keywords
        if not overlap and len(cap_words) > 1:
            unmentioned.append(cap)

    report = {
        "skill_dir": str(skill_dir),
        "skill_name": skill_dir.name,
        "md_claims": {
            "total_claims": len(md_claims["claimed_features"]),
            "features": md_claims["claimed_features"],
        },
        "code_analysis": {
            "functions": function_analysis.get("summary", {}).get("functions", 0),
            "classes": function_analysis.get("summary", {}).get("classes", 0),
            "external_calls": function_analysis.get("summary", {}).get("external_calls", 0),
        },
        "consistency": {
            "verified": verified,
            "unverified": unverified,
            "needs_review": needs_review,
            "unmentioned": unmentioned,
            "instructions": instruction_claims,
            "external_deps": external_deps,
        },
        "scores": {
            "verified_count": len(verified),
            "unverified_count": len(unverified),
            "needs_review_count": len(needs_review),
            "unmentioned_count": len(unmentioned),
            "instruction_count": len(instruction_claims),
            "external_dep_count": len(external_deps),
            "total_claims": len(md_claims["claimed_features"]),
        },
        "usage_commands": md_claims["usage_commands"],
    }

    # 判定：排除指令和外部依赖后，只看核心声称
    core_unverified = len(unverified)
    if core_unverified > 0 and not needs_review:
        report["verdict"] = "⚠️ 存在未验证的声称（可能夸大）"
    elif needs_review:
        report["verdict"] = "🟠 部分声称需人工审查"
    elif unmentioned:
        report["verdict"] = "📋 存在未在 README 中提及的功能"
    else:
        report["verdict"] = "✅ 声称与实现一致"

    return report


def format_consistency_report(report: dict) -> str:
    """格式化一致性报告为可读文本"""
    lines = []
    name = report["skill_name"]
    lines.append(f"📋 功能一致性报告: {name}")
    lines.append("━" * 40)

    scores = report["scores"]

    if report["consistency"]["verified"]:
        lines.append(f"\n✅ 已验证 ({scores['verified_count']}):")
        for item in report["consistency"]["verified"]:
            lines.append(f"  • {item['claim']}")
            if item.get("matched_keywords"):
                kw_str = ", ".join(item["matched_keywords"][:3])
                lines.append(f"    ↳ 匹配: {kw_str}")
            if item.get("semantic_similarity"):
                lines.append(f"    ↳ 语义相似度: {item['semantic_similarity']:.4f} ({item.get('semantic_verdict', '')})")

    if report["consistency"]["unverified"]:
        lines.append(f"\n⚠️ 未验证 ({scores['unverified_count']}) — 声称但代码未找到:")
        for item in report["consistency"]["unverified"]:
            lines.append(f"  • {item['claim']}")
            if item.get("semantic_similarity"):
                lines.append(f"    ↳ 语义相似度: {item['semantic_similarity']:.4f} ({item.get('semantic_verdict', '')})")

    if report["consistency"]["needs_review"]:
        lines.append(f"\n🟠 需人工审查 ({scores['needs_review_count']}) — 部分匹配:")
        for item in report["consistency"]["needs_review"]:
            lines.append(f"  • {item['claim']}")
            if item.get("matched_keywords"):
                kw_str = ", ".join(item["matched_keywords"][:3])
                lines.append(f"    ↳ 部分匹配: {kw_str}")
            if item.get("semantic_similarity"):
                lines.append(f"    ↳ 语义相似度: {item['semantic_similarity']:.4f} ({item.get('semantic_verdict', '')})")

    if report["consistency"]["unmentioned"]:
        lines.append(f"\n📋 未提及 ({scores['unmentioned_count']}) — 代码中有但 README 未说明:")
        for item in report["consistency"]["unmentioned"][:10]:
            lines.append(f"  • {item}")

    if report["consistency"].get("instructions"):
        lines.append(f"\n📝 指令/约束 ({scores.get('instruction_count', 0)}) — 非代码功能，不计入未验证:")
        for item in report["consistency"]["instructions"]:
            lines.append(f"  • [指令] {item['claim'][:80]}")

    if report["consistency"].get("external_deps"):
        lines.append(f"\n🔗 外部依赖 ({scores.get('external_dep_count', 0)}) — 功能由外部工具实现:")
        for item in report["consistency"]["external_deps"]:
            lines.append(f"  • [外部:{item['external_type']}] {item['claim'][:80]}")

    if report.get("usage_commands"):
        lines.append(f"\n📌 提取到的使用命令:")
        for cmd in report["usage_commands"][:5]:
            lines.append(f"  $ {cmd}")

    lines.append(f"\n{'━' * 40}")
    lines.append(f"结论: {report['verdict']}")

    return "\n".join(lines)


# ─── 主函数 ──────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    skill_dir = Path(sys.argv[1])
    if not skill_dir.exists():
        print(f"❌ 路径不存在: {skill_dir}")
        sys.exit(1)

    report = check_consistency(skill_dir)
    print(format_consistency_report(report))
    print("\n--- JSON ---")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
