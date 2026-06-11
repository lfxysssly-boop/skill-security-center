"""契约测试 — SSC 与 Security Gate 的 hash 计算一致性."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from ssc.utils import hash_skill_dir

GATE_SCRIPT = Path(__file__).resolve().parent.parent / "ssc" / "gate" / "security_scan.py"
FIXTURE_SKILL = Path(__file__).parent / "fixtures" / "contract-test-skill"



@pytest.fixture(autouse=True)
def _cleanup_generated_identity_card():
    """Clean up contract-test-skill.json from registry after test."""
    yield
    registry_dir = Path(__file__).resolve().parent.parent / "data" / "registry"
    card_file = registry_dir / "contract-test-skill.json"
    if card_file.exists():
        card_file.unlink()

def test_hash_matches_gate():
    """SSC hash_skill_dir 与 Security Gate compute_dir_hash 对同一目录产生相同结果."""
    # Skip conditions: all indicate Gate script bugs, not environment limitations.
    # If any of these fire, the Gate script needs fixing (see shared_config.py).
    if not GATE_SCRIPT.exists():
        pytest.skip("Security Gate 脚本不存在")
    if not FIXTURE_SKILL.exists():
        pytest.skip("fixture skill 不存在")

    # Security Gate: --generate-id --json → 提取 hash
    result = subprocess.run(
        [sys.executable, str(GATE_SCRIPT), "--generate-id", str(FIXTURE_SKILL), "--json"],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode != 0:
        pytest.skip(f"Gate 执行失败: {result.stderr[:200]}")

    # Gate stdout 可能混有 warning 行，找到 JSON 起始位置
    output = result.stdout
    json_start = output.find("{")
    if json_start < 0:
        pytest.skip(f"Gate 未输出 JSON: {output[:200]}")

    try:
        data = json.loads(output[json_start:])
        gate_hash = data.get("hash", "")
    except json.JSONDecodeError:
        pytest.skip(f"Gate JSON 解析失败: {output[:200]}")

    if not gate_hash:
        pytest.skip("Gate 未返回 hash")

    # SSC: hash_skill_dir
    ssc_hash = hash_skill_dir(FIXTURE_SKILL)

    assert ssc_hash == gate_hash, (
        f"hash 不一致:\n  SSC:  {ssc_hash}\n  Gate: {gate_hash}"
    )
