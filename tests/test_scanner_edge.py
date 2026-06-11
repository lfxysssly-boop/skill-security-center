"""SSC Scanner 边界测试 — 异常输入、超时、混合输出等极端场景."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch, MagicMock

from ssc.models import ScanResult, ScanStatus
from ssc.scanner import EmbeddedProvider
from ssc.utils import parse_last_json


def _make_completed_process(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    """构造 CompletedProcess 测试对象."""
    return subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _valid_scan_json(name: str = "test-skill") -> str:
    """返回一条合法的扫描 JSON 字符串."""
    return json.dumps({
        "name": name,
        "scan": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 1,
            "findings": [
                {"rule_id": "R001", "severity": "low", "message": "minor issue"}
            ],
        },
        "hash_check": {"consistent": True},
    })


def _make_provider() -> EmbeddedProvider:
    """创建一个不依赖真实文件的 EmbeddedProvider."""
    from pathlib import Path
    provider = EmbeddedProvider.__new__(EmbeddedProvider)
    provider._timeout = 300
    provider._cfg = MagicMock()
    provider._gate_script = Path("/fake/security_scan.py")
    provider._cfg.single_scan_timeout = 300
    provider._cfg.batch_timeout = 7200
    return provider


# ───────────────────── 1. malformed JSON ─────────────────────

@patch("ssc.scanner.subprocess.run")
def test_scanner_handles_malformed_json(mock_run) -> None:
    """stdout 为完全非 JSON 文本时，audit() 返回 status=error."""
    mock_run.return_value = _make_completed_process(
        stdout="not json at all",
        stderr="",
        returncode=0,
    )
    provider = _make_provider()
    result = provider.audit("test-skill")

    assert result.status == ScanStatus.ERROR
    assert result.name == "test-skill"


# ───────────────────── 2. timeout ─────────────────────

@patch("ssc.scanner.subprocess.run")
def test_scanner_handles_timeout(mock_run) -> None:
    """subprocess.TimeoutExpired 时，audit() 返回 status=timeout."""
    mock_run.side_effect = subprocess.TimeoutExpired(cmd="security_scan.py", timeout=300)
    provider = _make_provider()
    result = provider.audit("test-skill")

    assert result.status == ScanStatus.TIMEOUT
    assert result.name == "test-skill"


# ───────────────────── 3. stderr prefix ─────────────────────

@patch("ssc.scanner.subprocess.run")
def test_scanner_handles_stderr_prefix(mock_run) -> None:
    """stdout 前缀混入 WARNING/ERROR 行，后跟合法 JSON，仍能正常解析."""
    raw = _valid_scan_json()
    mixed_stdout = "WARNING:xxx\nERROR:xxx\n" + raw
    mock_run.return_value = _make_completed_process(
        stdout=mixed_stdout,
        stderr="",
        returncode=0,
    )
    provider = _make_provider()
    result = provider.audit("test-skill")

    assert result.status == ScanStatus.PASSED
    assert result.name == "test-skill"
    assert result.low == 1


# ───────────────────── 4. empty stdout ─────────────────────

@patch("ssc.scanner.subprocess.run")
def test_scanner_handles_empty_stdout(mock_run) -> None:
    """stdout 为空且 returncode 非零时，audit() 返回 status=error."""
    mock_run.return_value = _make_completed_process(
        stdout="",
        stderr="internal error",
        returncode=2,
    )
    provider = _make_provider()
    result = provider.audit("test-skill")

    assert result.status == ScanStatus.ERROR
    assert result.name == "test-skill"


# ───────────────────── 5. returncode non-zero with valid JSON ─────────────────────

@patch("ssc.scanner.subprocess.run")
def test_scanner_handles_returncode_nonzero(mock_run) -> None:
    """returncode=1 但 stdout 有合法 JSON 时，仍能正常解析."""
    mock_run.return_value = _make_completed_process(
        stdout=_valid_scan_json(),
        stderr="some warning",
        returncode=1,
    )
    provider = _make_provider()
    result = provider.audit("test-skill")

    # 有 stdout 所以不会走 error 分支，而是尝试解析 JSON
    assert result.status == ScanStatus.PASSED
    assert result.name == "test-skill"
    assert result.low == 1


# ───────────────────── 6. multiple JSON objects ─────────────────────

def test_parse_last_json_multiple_objects() -> None:
    """stdout 含 2 个 JSON 对象时，parse_last_json 返回最后一个."""
    obj1 = json.dumps({"name": "first", "scan": {"critical": 5}})
    obj2 = json.dumps({"name": "second", "scan": {"critical": 0}})
    stdout = obj1 + "\n" + obj2

    result = parse_last_json(stdout)

    assert result["name"] == "second"
    assert result["scan"]["critical"] == 0


# ───────────────────── 7. JSON embedded in log text ─────────────────────

def test_parse_last_json_embedded_json_in_text() -> None:
    """JSON 嵌在大段日志文本中时，parse_last_json 仍能正确提取."""
    inner = {"name": "embedded-skill", "scan": {"critical": 0, "high": 1, "findings": []}}
    log_text = (
        "INFO  Starting security gate...\n"
        "DEBUG Loading rules from /etc/rules/\n"
        "Scanning 42 files...\n"
        "Progress complete\n"
        + json.dumps(inner) + "\n"
        "INFO  Done.\n"
    )

    result = parse_last_json(log_text)

    assert result["name"] == "embedded-skill"
    assert result["scan"]["high"] == 1


# ───────────────────── 8. parse_last_json skips bare numbers ─────────────────────

def test_parse_last_json_skips_bare_numbers() -> None:
    """日志中的裸数字（如 100、2025）不应干扰 JSON 对象提取."""
    obj = {"name": "real-skill", "scan": {"critical": 0, "high": 0, "medium": 0, "low": 0}}
    text = "Progress: 100% done in 2025\n" + json.dumps(obj) + "\nTotal: 42"
    result = parse_last_json(text)
    assert result["name"] == "real-skill"
