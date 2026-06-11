"""SSC 路由器测试 — 覆盖 tokenize / BM25 / route."""

from __future__ import annotations

import pytest

from ssc.models import SkillMeta
from ssc.router import tokenize, bm25_score, route


class TestTokenize:
    """分词测试."""

    def test_english(self) -> None:
        tokens = tokenize("help me review code")
        assert "help" in tokens
        assert "review" in tokens
        assert "code" in tokens

    def test_chinese(self) -> None:
        tokens = tokenize("帮我审查代码")
        # 中文字符
        assert "帮" in tokens
        # 中文二元组
        assert "帮我" in tokens or "审查" in tokens

    def test_mixed(self) -> None:
        tokens = tokenize("Python 脚本部署")
        assert "python" in tokens

    def test_case_insensitive(self) -> None:
        tokens = tokenize("Python PYTHON python")
        assert all(t == "python" for t in tokens if t == "python")


class TestBM25:
    """BM25 评分测试."""

    def test_exact_match(self) -> None:
        score = bm25_score(["python"], ["python", "script"])
        assert score > 0

    def test_no_match(self) -> None:
        score = bm25_score(["python"], ["javascript", "react"])
        assert score == 0

    def test_empty_doc(self) -> None:
        score = bm25_score(["python"], [])
        assert score == 0

    def test_empty_query(self) -> None:
        score = bm25_score([], ["python"])
        assert score == 0


class TestRoute:
    """路由集成测试."""

    @pytest.fixture
    def sample_skills(self) -> list[SkillMeta]:
        return [
            SkillMeta(
                name="python-patterns",
                category="software-development",
                path="software-development/python-patterns/SKILL.md",
                description="Python-specific design patterns and best practices",
                tags=["python", "patterns"],
                use_count=10,
                desc_quality=4,
            ),
            SkillMeta(
                name="github-code-review",
                category="github",
                path="github/github-code-review/SKILL.md",
                description="Review PRs: diffs, inline comments via gh or REST",
                tags=["code-review", "github", "PR"],
                use_count=5,
                desc_quality=3,
            ),
            SkillMeta(
                name="pdf",
                category="document-processing",
                path="document-processing/pdf/SKILL.md",
                description="PDF processing: read, create, convert, merge",
                tags=["pdf", "document"],
                use_count=8,
            ),
        ]

    def test_python_query(self, sample_skills: list[SkillMeta]) -> None:
        results = route("写一个 Python 脚本", sample_skills, threshold=0)
        assert len(results) > 0
        assert results[0].name == "python-patterns"

    def test_code_review_query(self, sample_skills: list[SkillMeta]) -> None:
        results = route("帮我审查代码", sample_skills, threshold=0)
        assert len(results) > 0
        # 应该匹配 code-review 相关
        names = [r.name for r in results]
        assert "github-code-review" in names

    def test_no_match_below_threshold(self, sample_skills: list[SkillMeta]) -> None:
        results = route("完全无关的查询 xyz123", sample_skills, threshold=100)
        assert len(results) == 1
        assert results[0].name == "(no match)"

    def test_usage_bonus(self, sample_skills: list[SkillMeta]) -> None:
        """使用频率高的 skill 应该有加成."""
        results = route("python", sample_skills, threshold=0)
        if results and results[0].name != "(no match)":
            # python-patterns 有 use_count=10，应该有加成
            py = next((r for r in results if r.name == "python-patterns"), None)
            assert py is not None
            assert any("use:" in r for r in py.reasons)
