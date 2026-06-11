"""SSC 白名单测试 — P2-9 验证.

测试白名单功能：
  1. 添加白名单规则
  2. 移除白名单规则
  3. 列出白名单规则
  4. 白名单过滤扫描结果
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

# ─── 模块导入 ─────────────────────────────────────────────────

sys.path.insert(0, str(Path(__file__).parent.parent / "ssc"))
sys.path.insert(0, str(Path(__file__).parent.parent / "ssc" / "gate"))


# ─── 白名单管理测试 ─────────────────────────────────────────


class TestWhitelistManagement:
    """白名单管理功能测试."""

    def test_add_whitelist_rule(self, tmp_path):
        """测试: 添加白名单规则."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 添加白名单规则
            updated_card = signer.add_whitelist_rule("test-skill", "hardcoded_api_key")

            assert "whitelist" in updated_card
            assert "hardcoded_api_key" in updated_card["whitelist"]

    def test_remove_whitelist_rule(self, tmp_path):
        """测试: 移除白名单规则."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件（已有白名单）
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
            "whitelist": ["hardcoded_api_key", "curl_pipe_shell"],
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 移除白名单规则
            updated_card = signer.remove_whitelist_rule("test-skill", "hardcoded_api_key")

            assert "whitelist" in updated_card
            assert "hardcoded_api_key" not in updated_card["whitelist"]
            assert "curl_pipe_shell" in updated_card["whitelist"]

    def test_get_whitelist(self, tmp_path):
        """测试: 获取白名单规则列表."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
            "whitelist": ["hardcoded_api_key"],
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 获取白名单
            whitelist = signer.get_whitelist("test-skill")

            assert whitelist == ["hardcoded_api_key"]

    def test_get_whitelist_empty(self, tmp_path):
        """测试: 获取空白名单."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件（无白名单）
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 获取白名单
            whitelist = signer.get_whitelist("test-skill")

            assert whitelist == []

    def test_get_whitelist_nonexistent(self, tmp_path):
        """测试: 获取不存在的 Skill 白名单."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 获取白名单
            whitelist = signer.get_whitelist("nonexistent-skill")

            assert whitelist == []


# ─── 白名单过滤测试 ─────────────────────────────────────────


class TestWhitelistFiltering:
    """白名单过滤功能测试."""

    def test_whitelist_filters_findings(self, tmp_path):
        """测试: 白名单过滤扫描结果."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
            "whitelist": ["hardcoded_api_key"],
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟扫描结果
        findings = [
            {"rule": "hardcoded_api_key", "severity": "critical", "file": "test.py"},
            {"rule": "curl_pipe_shell", "severity": "critical", "file": "test.py"},
        ]

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 获取白名单
            whitelist = signer.get_whitelist("test-skill")

            # 过滤结果
            filtered = [f for f in findings if f.get("rule") not in whitelist]

            assert len(filtered) == 1
            assert filtered[0]["rule"] == "curl_pipe_shell"

    def test_whitelist_no_filter(self, tmp_path):
        """测试: 白名单为空时不过滤."""
        from ssc.gate.identity_signer import IdentitySigner
        from ssc import config as config_module

        # 创建模拟的身份证文件（无白名单）
        registry_dir = tmp_path / "registry"
        registry_dir.mkdir()
        card = {
            "name": "test-skill",
            "version": "1.0.0",
            "hash": "sha256:abc123",
        }
        card_path = registry_dir / "test-skill.json"
        card_path.write_text(json.dumps(card), encoding="utf-8")

        # 模拟扫描结果
        findings = [
            {"rule": "hardcoded_api_key", "severity": "critical", "file": "test.py"},
            {"rule": "curl_pipe_shell", "severity": "critical", "file": "test.py"},
        ]

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            signer = IdentitySigner()

            # 获取白名单
            whitelist = signer.get_whitelist("test-skill")

            # 过滤结果
            filtered = [f for f in findings if f.get("rule") not in whitelist]

            assert len(filtered) == 2


# ─── CLI 白名单命令测试 ─────────────────────────────────────


class TestWhitelistCLI:
    """CLI 白名单命令测试."""

    def test_whitelist_list_empty(self, tmp_path):
        """测试: 列出空白名单."""
        from ssc.cli import cmd_whitelist
        from ssc import config as config_module

        # 模拟参数
        args = MagicMock()
        args.action = "list"
        args.name = "test-skill"

        # 模拟配置
        mock_cfg = MagicMock()
        mock_cfg.data_dir = tmp_path
        with patch.object(config_module, "get_config", return_value=mock_cfg):
            # 执行命令
            result = cmd_whitelist(args)

            assert result == 0

    def test_whitelist_add_no_rule(self):
        """测试: 添加白名单时缺少 --rule 参数."""
        from ssc.cli import cmd_whitelist

        # 模拟参数
        args = MagicMock()
        args.action = "add"
        args.name = "test-skill"
        args.rule = None

        # 执行命令
        result = cmd_whitelist(args)

        assert result == 1

    def test_whitelist_remove_no_rule(self):
        """测试: 移除白名单时缺少 --rule 参数."""
        from ssc.cli import cmd_whitelist

        # 模拟参数
        args = MagicMock()
        args.action = "remove"
        args.name = "test-skill"
        args.rule = None

        # 执行命令
        result = cmd_whitelist(args)

        assert result == 1
