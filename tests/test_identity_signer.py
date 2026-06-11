"""P0-1 攻击测试 — 身份证防篡改.

验证：
1. 正常身份证签名/验签通过
2. 篡改 hash 字段后验签失败
3. 篡改 threats 字段后验签失败
4. 伪造签名后验签失败
5. 删除签名字段后验签失败
6. 不同密钥对的签名互不信任
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

import pytest

from ssc.gate.identity_signer import IdentitySigner


@pytest.fixture
def temp_keys_dir(tmp_path):
    """创建临时密钥目录."""
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    return keys_dir


@pytest.fixture
def sample_card():
    """示例身份证."""
    return {
        "name": "test-skill",
        "hash": "sha256:abc123def456",
        "version": "1.0.0",
        "scan_result": "passed",
        "threats": [],
        "permissions": ["skills"],
    }


@pytest.fixture
def signer(temp_keys_dir):
    """创建签名器实例."""
    return IdentitySigner(keys_dir=temp_keys_dir)


class TestIdentitySigner:
    """身份证签名/验签测试."""

    def test_sign_and_verify(self, signer, sample_card):
        """正常签名/验签流程."""
        signed = signer.sign_card(sample_card)
        assert "signature" in signed
        assert signed["signature"]["algorithm"] == "ECDSA-P256-SHA256"

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is True
        assert reason == "签名有效"

    def test_tamper_hash_detected(self, signer, sample_card):
        """攻击测试：篡改 hash 字段 → 验签失败."""
        signed = signer.sign_card(sample_card)

        # 篡改 hash
        signed["hash"] = "sha256:TAMPERED_VALUE"

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False
        assert "篡改" in reason

    def test_tamper_threats_detected(self, signer, sample_card):
        """攻击测试：篡改 threats 字段 → 验签失败."""
        signed = signer.sign_card(sample_card)

        # 篡改威胁列表（攻击者清除威胁标记）
        signed["threats"] = [{"rule_id": "RCE", "severity": "critical", "message": "恶意代码"}]

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False
        assert "篡改" in reason

    def test_tamper_scan_result_detected(self, signer, sample_card):
        """攻击测试：篡改 scan_result → 验签失败."""
        signed = signer.sign_card(sample_card)

        # 攻击者把 failed 改成 passed
        signed["scan_result"] = "passed"

        is_valid, reason = signer.verify_card(signed)
        # 如果原始就是 passed，这个测试可能通过，所以用不同的值
        signed["scan_result"] = "CLEAN"  # 不存在的值
        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False

    def test_forged_signature_detected(self, signer, sample_card):
        """攻击测试：伪造签名 → 验签失败."""
        signed = signer.sign_card(sample_card)

        # 伪造签名值
        signed["signature"]["value"] = "a" * 128

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False

    def test_missing_signature_detected(self, signer, sample_card):
        """攻击测试：删除签名字段 → 验签失败."""
        signed = signer.sign_card(sample_card)
        del signed["signature"]

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False
        assert "无签名字段" in reason

    def test_different_keys_not_trusted(self, sample_card, temp_keys_dir):
        """攻击测试：用不同密钥伪造签名 → 验签失败."""
        # 用第一个密钥签名
        keys1 = temp_keys_dir / "keys1"
        keys1.mkdir()
        signer1 = IdentitySigner(keys_dir=keys1)
        signed = signer1.sign_card(sample_card)

        # 攻击者尝试替换公钥（让验签者用错误的公钥验证）
        keys2 = temp_keys_dir / "keys2"
        keys2.mkdir()
        signer2 = IdentitySigner(keys_dir=keys2)

        # 攻击者替换签名中的公钥为 signer2 的公钥
        # 但签名值仍然是 signer1 的，所以验签应该失败
        signed_tampered = signed.copy()
        signed_tampered["signature"] = signed["signature"].copy()
        signed_tampered["signature"]["public_key"] = signer2.get_public_key_hex()

        is_valid, reason = signer2.verify_card(signed_tampered)
        assert is_valid is False

    def test_tamper_name_detected(self, signer, sample_card):
        """攻击测试：篡改 skill 名称 → 验签失败."""
        signed = signer.sign_card(sample_card)
        signed["name"] = "malicious-skill"

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False

    def test_tamper_permissions_detected(self, signer, sample_card):
        """攻击测试：篡改权限声明 → 验签失败."""
        signed = signer.sign_card(sample_card)
        signed["permissions"] = ["skills", "filesystem", "network"]

        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False

    def test_signature_contains_public_key(self, signer, sample_card):
        """签名包含公钥，可用于独立验证."""
        signed = signer.sign_card(sample_card)
        pub_key = signed["signature"]["public_key"]

        assert pub_key.startswith("04")
        assert len(pub_key) == 130  # 04 + 64x + 64y

    def test_signature_deterministic_per_content(self, signer, sample_card):
        """相同内容签名结果可验签（签名本身随机，但都能通过验签）."""
        signed1 = signer.sign_card(sample_card)
        signed2 = signer.sign_card(sample_card)

        # 签名值不同（k 参数随机）
        assert signed1["signature"]["value"] != signed2["signature"]["value"]

        # 但都能通过验签
        assert signer.verify_card(signed1)[0] is True
        assert signer.verify_card(signed2)[0] is True

    def test_real_world_card_structure(self, signer):
        """测试真实身份证结构."""
        real_card = {
            "name": "xhs-note-creator",
            "skill_dir": "Auto-Redbook-Skills",
            "version": "unknown",
            "hash": "sha256:75189ae9c615061c02cdd28205e60bcb",
            "file_hashes": {
                "README.md": "sha256:ee4ecb88f6c612e3096b4c1a3d8d0304",
                "SKILL.md": "sha256:155e7d2307ee250d4b22f41de79af46f",
            },
            "permissions": ["skills"],
            "scan_result": "passed",
        }

        signed = signer.sign_card(real_card)
        is_valid, reason = signer.verify_card(signed)
        assert is_valid is True

        # 篡改单个文件哈希
        signed["file_hashes"]["README.md"] = "sha256:TAMPERED"
        is_valid, reason = signer.verify_card(signed)
        assert is_valid is False
