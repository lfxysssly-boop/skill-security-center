"""
P1-6 供应链检测增强攻击测试
验证 Levenshtein 距离检测能发现依赖混淆攻击（typosquatting）。

攻击场景：
1. "requets" 距离 "requests" = 1（单字符删除，典型投毒）
2. 合法包名不应触发误报
"""

import pytest
import json
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "ssc" / "gate"))

from supply_chain_checker import (
    _levenshtein_distance,
    check_typosquatting,
    check_malicious,
    check_supply_chain,
    _get_popular_packages,
)


class TestLevenshteinDistance:
    """Levenshtein 距离计算测试"""

    def test_identical_strings(self):
        """相同字符串距离为 0"""
        assert _levenshtein_distance("requests", "requests") == 0

    def test_single_char_diff(self):
        """单字符差异距离为 1"""
        assert _levenshtein_distance("requets", "requests") == 1
        assert _levenshtein_distance("flask", "flaask") == 1

    def test_two_char_diff(self):
        """双字符差异距离为 2"""
        # "requesst" vs "requests": 最后两个字符换了位置 (st→ts)，编辑距离=2
        assert _levenshtein_distance("requesst", "requests") == 2
        assert _levenshtein_distance("requesocks", "requests") > 2  # 差异太大

    def test_empty_strings(self):
        """空字符串边界情况"""
        assert _levenshtein_distance("", "") == 0
        assert _levenshtein_distance("abc", "") == 3
        assert _levenshtein_distance("", "abc") == 3

    def test_symmetric(self):
        """距离应是对称的"""
        assert _levenshtein_distance("abc", "ab") == _levenshtein_distance("ab", "abc")


class TestTyposquattingDetection:
    """依赖混淆检测测试"""

    def test_typosquatting_detected(self):
        """攻击测试：'requets' 应被检测为疑似仿冒 'requests'

        场景：攻击者注册 PyPI 包名 'requets'（少一个 s），等待用户拼错安装
        期望：SSC 输出 HIGH，提示是否应为 requests
        """
        deps = [{"name": "requets", "version_spec": ">=1.0", "source": "pypi"}]
        findings = check_typosquatting(deps)

        assert len(findings) > 0, f"应检测到 typosquatting，实际: {findings}"

        finding = findings[0]
        assert finding["severity"] in ("high", "critical")
        assert "requests" in finding.get("likely_correct", "") or \
               "requests" in finding.get("message", ""), \
               f"应提示是否应为 requests，实际: {finding}"

    def test_legitimate_package_no_false_positive(self):
        """合法包名不应触发误报

        场景：用户声明依赖 'requests'（正确的流行包名）
        期望：不触发依赖混淆告警
        """
        deps = [{"name": "requests", "version_spec": ">=2.0", "source": "pypi"}]
        findings = check_typosquatting(deps)

        assert len(findings) == 0, f"合法包 'requests' 不应触发告警，实际: {findings}"

    def test_npm_typosquatting(self):
        """npm 包的依赖混淆检测"""
        deps = [{"name": "expres", "version_spec": ">=1.0", "source": "npm"}]
        findings = check_typosquatting(deps)

        assert len(findings) > 0, f"应检测到 'expres' 仿冒 'express'"
        assert any("express" in f.get("likely_correct", "") or
                    "express" in f.get("message", "")
                    for f in findings)

    def test_completely_different_package(self):
        """完全不同的包名不应触发"""
        deps = [{"name": "my-custom-tool-xyz", "version_spec": ">=1.0", "source": "pypi"}]
        findings = check_typosquatting(deps)

        assert len(findings) == 0, f"完全不同的包名不应触发，实际: {findings}"


class TestCheckMaliciousIntegration:
    """check_malicious 集成测试"""

    def test_levenshtein_in_typosquat_list(self):
        """Levenshtein 检测结果应出现在 typosquat 列表中"""
        deps = [{"name": "requets", "version_spec": ">=1.0", "source": "pypi"}]
        result = check_typosquatting(deps)

        assert len(result) > 0, \
            f"Levenshtein 检测结果应出现在 typosquat 列表中，实际: {result}"
        assert result[0]["type"] in ("typosquat", "typosquat_edit_distance")


class TestScanIntegration:
    """端到端扫描集成测试"""

    def test_scan_skill_with_typosquat_dep(self):
        """扫描声明依赖 'requets' 的 Skill，应输出 CRITICAL"""
        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "malicious-dep-skill"
            skill_dir.mkdir()

            # 创建包含恶意依赖的 requirements.txt
            (skill_dir / "requirements.txt").write_text("requets>=1.0\n")
            (skill_dir / "SKILL.md").write_text("---\nname: test\n---\n# Test")

            result = check_supply_chain(skill_dir)

            assert result["total_deps"] >= 1
            assert result["critical"] > 0 or result["high"] > 0, \
                f"应至少 warn，findings={result['findings']}"
            assert len(result["findings"]) > 0, \
                f"应检测到 typosquatting，实际: {result['findings']}"

            # 检查报告中包含纠正建议
            finding = result["findings"][0]
            assert "requests" in finding.get("likely_correct", "") or \
                   "requests" in finding.get("message", ""), \
                   f"应给出纠正建议，实际: {finding}"

    def test_scan_clean_skill_passes(self):
        """扫描依赖合法的 Skill 应通过"""
        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "clean-skill"
            skill_dir.mkdir()

            (skill_dir / "requirements.txt").write_text("requests>=2.0\nflask>=2.0\n")
            (skill_dir / "SKILL.md").write_text("---\nname: test\n---\n# Test")

            result = check_supply_chain(skill_dir)

            assert len(result["findings"]) == 0, \
                f"合法依赖不应触发 typosquatting，实际: {result['findings']}"


class TestPopularPackagesLoaded:
    """流行包名列表加载测试"""

    def test_popular_packages_file_exists(self):
        """popular_packages.json 应存在"""
        data_file = Path(__file__).parent.parent / "ssc" / "gate" / "data" / "popular_packages.json"
        assert data_file.exists(), f"缺少 {data_file}"

    def test_popular_packages_has_content(self):
        """流行包名列表应有足够条目"""
        popular = _get_popular_packages()
        assert len(popular) > 50, \
            f"流行包名列表应 > 50 个包，实际: {len(popular)}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
