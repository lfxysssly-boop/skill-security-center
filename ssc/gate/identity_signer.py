"""SSC 身份证签名/验签 — ECDSA 非对称加密.

P0-1 解决方案：
- 首次运行自动生成 ECDSA 密钥对（P-256 曲线）
- 身份证生成时用私钥对 JSON 内容签名，写入 signature 字段
- 读取身份证时先验签，验签失败 → UNTRUSTED
- 密钥存储在 data/keys/ 目录，权限 600

用法:
    from ssc.gate.identity_signer import IdentitySigner
    signer = IdentitySigner()
    # 签名
    signed_card = signer.sign_card(card_dict)
    # 验签
    is_valid = signer.verify_card(signed_card)
"""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
import time
from pathlib import Path
from typing import Any

from ssc.utils import get_logger

logger = get_logger("identity_signer")

# ───────────────────── ECDSA 纯标准库实现 ─────────────────────
# 使用 NIST P-256 曲线（secp256r1 / prime256v1）
# 不依赖任何第三方库，纯 Python 实现

# P-256 曲线参数
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _modinv(a: int, m: int) -> int:
    """模逆（扩展欧几里得算法）."""
    if a < 0:
        a = a % m
    g, x, _ = _extended_gcd(a, m)
    if g != 1:
        raise ValueError("模逆不存在")
    return x % m


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """扩展欧几里得算法."""
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    """椭圆曲线点加法."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 + _P256_A) * _modinv(2 * y1, _P256_P) % _P256_P
    else:
        lam = (y2 - y1) * _modinv(x2 - x1, _P256_P) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _point_mul(k: int, p: tuple[int, int]) -> tuple[int, int] | None:
    """椭圆曲线标量乘法（double-and-add）."""
    result: tuple[int, int] | None = None
    addend = p
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


# 基点 G
_G = (_P256_GX, _P256_GY)


def _generate_keypair() -> tuple[int, tuple[int, int]]:
    """生成 ECDSA 密钥对（P-256）."""
    private_key = secrets.randbelow(_P256_N - 1) + 1
    public_key = _point_mul(private_key, _G)
    if public_key is None:
        raise ValueError("密钥生成失败")
    return private_key, public_key


def _sign(private_key: int, message_hash: bytes) -> tuple[int, int]:
    """ECDSA 签名."""
    z = int.from_bytes(message_hash[:32], "big")
    while True:
        k = secrets.randbelow(_P256_N - 1) + 1
        point = _point_mul(k, _G)
        if point is None:
            continue
        r = point[0] % _P256_N
        if r == 0:
            continue
        s = (_modinv(k, _P256_N) * (z + r * private_key)) % _P256_N
        if s == 0:
            continue
        return (r, s)


def _verify(public_key: tuple[int, int], message_hash: bytes, signature: tuple[int, int]) -> bool:
    """ECDSA 验签."""
    r, s = signature
    if r <= 0 or r >= _P256_N or s <= 0 or s >= _P256_N:
        return False
    z = int.from_bytes(message_hash[:32], "big")
    s_inv = _modinv(s, _P256_N)
    u1 = (z * s_inv) % _P256_N
    u2 = (r * s_inv) % _P256_N
    point = _point_add(_point_mul(u1, _G), _point_mul(u2, public_key))
    if point is None:
        return False
    return point[0] % _P256_N == r


def _serialize_public_key(pubkey: tuple[int, int]) -> str:
    """序列化公钥为 hex 字符串."""
    x_hex = format(pubkey[0], "064x")
    y_hex = format(pubkey[1], "064x")
    return f"04{x_hex}{y_hex}"


def _deserialize_public_key(pubkey_hex: str) -> tuple[int, int]:
    """从 hex 字符串反序列化公钥."""
    if not pubkey_hex.startswith("04") or len(pubkey_hex) != 130:
        raise ValueError("无效的公钥格式")
    x = int(pubkey_hex[2:66], 16)
    y = int(pubkey_hex[66:130], 16)
    return (x, y)


def _serialize_signature(sig: tuple[int, int]) -> str:
    """序列化签名为 hex 字符串."""
    r_hex = format(sig[0], "064x")
    s_hex = format(sig[1], "064x")
    return f"{r_hex}{s_hex}"


def _deserialize_signature(sig_hex: str) -> tuple[int, int]:
    """从 hex 字符串反序列化签名."""
    if len(sig_hex) != 128:
        raise ValueError("无效的签名格式")
    r = int(sig_hex[:64], 16)
    s = int(sig_hex[64:], 16)
    return (r, s)


# ───────────────────── IdentitySigner ─────────────────────

class IdentitySigner:
    """身份证签名/验签管理器."""

    def __init__(self, keys_dir: Path | None = None, *, create: bool = True) -> None:
        """Load an existing pair or explicitly initialize a new local signer."""
        from ssc.config import get_config
        from ssc.local_files import lock_record

        self._keys_dir = keys_dir if keys_dir is not None else get_config().data_dir / "keys"
        if self._keys_dir.is_symlink():
            raise ValueError("密钥目录不得是链接")
        self._private_key_path = self._keys_dir / "ecdsa_private.key"
        self._public_key_path = self._keys_dir / "ecdsa_public.key"
        self._private_key: int | None = None
        self._public_key: tuple[int, int] | None = None
        if create:
            self._keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with lock_record(self._private_key_path):
                self._load_keys(create=True)
        else:
            self._load_keys(create=False)

    def _load_keys(self, *, create: bool) -> None:
        private, public = self._private_key_path, self._public_key_path
        if private.is_symlink() or public.is_symlink():
            raise ValueError("签发密钥文件不得是链接")
        if private.exists() or public.exists():
            if not private.is_file() or not public.is_file():
                raise ValueError("本机签发密钥不完整，请恢复原有密钥；不会自动重置")
            private_key = int(private.read_text(encoding="ascii").strip(), 16)
            public_key = _deserialize_public_key(public.read_text(encoding="ascii").strip())
            if not 1 <= private_key < _P256_N or _point_mul(private_key, _G) != public_key:
                raise ValueError("签发密钥不匹配，请恢复原有密钥")
            self._private_key, self._public_key = private_key, public_key
            return
        if not create:
            raise ValueError("本机签发私钥不存在")

        from ssc.local_files import write_bytes

        self._private_key, self._public_key = _generate_keypair()
        write_bytes(private, format(self._private_key, "064x").encode("ascii"), replace=False)
        write_bytes(public, _serialize_public_key(self._public_key).encode("ascii"), replace=False)
        logger.info("已初始化本机签发密钥对")

    def sign_card(self, card: dict[str, Any]) -> dict[str, Any]:
        """对身份证签名，返回带 signature 字段的新身份证."""
        if self._private_key is None:
            raise RuntimeError("私钥未加载")

        # 移除已有的 signature 字段（签名内容不包含签名本身）
        card_to_sign = {k: v for k, v in card.items() if k != "signature"}

        # 计算 JSON 内容的 SHA-256 哈希
        json_bytes = json.dumps(card_to_sign, sort_keys=True, ensure_ascii=False).encode("utf-8")
        content_hash = hashlib.sha256(json_bytes).digest()

        # ECDSA 签名
        if self._public_key is None:
            raise RuntimeError("公钥未加载")
        signature = _sign(self._private_key, content_hash)

        # 返回带签名的身份证
        signed_card = card.copy()
        signed_card["signature"] = {
            "algorithm": "ECDSA-P256-SHA256",
            "value": _serialize_signature(signature),
            "public_key": _serialize_public_key(self._public_key),
            "signed_at": time.time(),
        }
        return signed_card

    @staticmethod
    def verify_card(card: dict[str, Any], *, trusted_public_key: str | None = None) -> tuple[bool, str]:
        """验证身份证签名.

        Returns:
            (is_valid, reason): 验签结果和原因
        """
        signature_data = card.get("signature")
        if not signature_data:
            return False, "无签名字段"

        if not isinstance(signature_data, dict):
            return False, "签名字段格式错误"

        algorithm = signature_data.get("algorithm")
        if algorithm != "ECDSA-P256-SHA256":
            return False, f"不支持的签名算法: {algorithm}"

        try:
            sig_hex = signature_data.get("value", "")
            pub_hex = signature_data.get("public_key", "")
            if not isinstance(sig_hex, str) or not isinstance(pub_hex, str):
                return False, "签名/公钥格式错误"
            if trusted_public_key is not None and (not trusted_public_key or pub_hex != trusted_public_key):
                return False, "签发公钥与本地可信公钥不一致"
            signature = _deserialize_signature(sig_hex)
            public_key = _deserialize_public_key(pub_hex)
        except (ValueError, TypeError) as e:
            return False, f"签名/公钥格式错误: {e}"

        # 重建签名内容（移除 signature 字段）
        card_to_verify = {k: v for k, v in card.items() if k != "signature"}
        json_bytes = json.dumps(card_to_verify, sort_keys=True, ensure_ascii=False).encode("utf-8")
        content_hash = hashlib.sha256(json_bytes).digest()

        # ECDSA 验签
        try:
            is_valid = _verify(public_key, content_hash, signature)
            if is_valid:
                return True, "签名有效"
            else:
                return False, "签名验证失败：内容已被篡改"
        except Exception as e:
            return False, f"验签异常: {e}"

    def get_public_key_hex(self) -> str:
        """获取公钥 hex 字符串."""
        if self._public_key is None:
            raise RuntimeError("公钥未加载")
        return _serialize_public_key(self._public_key)

    def add_whitelist_rule(self, skill_name: str, rule_id: str) -> dict[str, Any]:
        """向身份证添加白名单规则.

        Args:
            skill_name: Skill 名称
            rule_id: 规则 ID（如 hardcoded_api_key）

        Returns:
            更新后的身份证
        """
        from ssc.config import get_config
        cfg = get_config()
        registry_dir = cfg.data_dir / "registry"
        card_path = registry_dir / f"{skill_name}.json"

        if not card_path.exists():
            raise FileNotFoundError(f"身份证不存在: {skill_name}")

        card = json.loads(card_path.read_text(encoding="utf-8"))

        # 初始化 whitelist 字段
        if "whitelist" not in card:
            card["whitelist"] = []

        # 添加规则（去重）
        if rule_id not in card["whitelist"]:
            card["whitelist"].append(rule_id)

        # 重新签名
        signed_card = self.sign_card(card)

        # 写回文件
        card_path.write_text(
            json.dumps(signed_card, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        logger.info(f"已添加白名单规则: {skill_name} -> {rule_id}")
        return signed_card

    def remove_whitelist_rule(self, skill_name: str, rule_id: str) -> dict[str, Any]:
        """从身份证移除白名单规则.

        Args:
            skill_name: Skill 名称
            rule_id: 规则 ID

        Returns:
            更新后的身份证
        """
        from ssc.config import get_config
        cfg = get_config()
        registry_dir = cfg.data_dir / "registry"
        card_path = registry_dir / f"{skill_name}.json"

        if not card_path.exists():
            raise FileNotFoundError(f"身份证不存在: {skill_name}")

        card = json.loads(card_path.read_text(encoding="utf-8"))

        # 移除规则
        if "whitelist" in card and rule_id in card["whitelist"]:
            card["whitelist"].remove(rule_id)

        # 重新签名
        signed_card = self.sign_card(card)

        # 写回文件
        card_path.write_text(
            json.dumps(signed_card, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        logger.info(f"已移除白名单规则: {skill_name} -> {rule_id}")
        return signed_card

    def get_whitelist(self, skill_name: str) -> list[str]:
        """获取 Skill 的白名单规则列表.

        Args:
            skill_name: Skill 名称

        Returns:
            白名单规则 ID 列表
        """
        from ssc.config import get_config
        cfg = get_config()
        registry_dir = cfg.data_dir / "registry"
        card_path = registry_dir / f"{skill_name}.json"

        if not card_path.exists():
            return []

        try:
            card = json.loads(card_path.read_text(encoding="utf-8"))
            return card.get("whitelist", [])
        except Exception:
            return []
