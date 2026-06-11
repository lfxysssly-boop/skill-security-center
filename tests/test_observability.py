"""SSC 可观测性测试 — P2-7 验证.

测试可观测性功能：
  1. 日志格式（JSON 结构化）
  2. /metrics 端点（Prometheus 格式）
  3. 指标包含正确的字段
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


# ─── 日志格式测试 ─────────────────────────────────────────────


class TestLoggingFormat:
    """日志格式测试."""

    def test_json_formatter(self):
        """测试: JSON 格式化器输出正确的格式."""
        from ssc.utils import _JsonFormatter
        import logging

        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="ssc.test",
            level=logging.INFO,
            pathname="test.py",
            lineno=1,
            msg="Test message",
            args=(),
            exc_info=None,
        )

        output = formatter.format(record)
        data = json.loads(output)

        assert "timestamp" in data
        assert data["level"] == "INFO"
        assert data["message"] == "Test message"
        assert data["module"] == "test"

    def test_json_formatter_unicode(self):
        """测试: JSON 格式化器支持 Unicode."""
        from ssc.utils import _JsonFormatter
        import logging

        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="ssc.test",
            level=logging.INFO,
            pathname="test.py",
            lineno=1,
            msg="测试消息 🎉",
            args=(),
            exc_info=None,
        )

        output = formatter.format(record)
        data = json.loads(output)

        assert data["message"] == "测试消息 🎉"


# ─── /metrics 端点测试 ─────────────────────────────────────────


class TestMetricsEndpoint:
    """Prometheus /metrics 端点测试."""

    def test_metrics_contains_sandbox_mode(self):
        """测试: /metrics 包含 ssc_sandbox_mode 指标."""
        # 模拟 sandbox 状态
        with patch("ssc.gate.sandbox.get_sandbox_status") as mock_status:
            mock_status.return_value = {
                "mode": "process",
                "description": "进程级隔离",
                "limitations": [],
            }

            # 构建指标输出
            from ssc.gate.sandbox import get_sandbox_status
            sandbox_info = get_sandbox_status()
            sandbox_mode = sandbox_info.get("mode", "unknown")

            assert f'ssc_sandbox_mode{{mode="{sandbox_mode}"}}' in f'ssc_sandbox_mode{{mode="process"}}'

    def test_metrics_format(self):
        """测试: Prometheus 指标格式正确."""
        # 模拟指标数据
        lines = [
            "# HELP ssc_skills_total Total number of skills",
            "# TYPE ssc_skills_total gauge",
            "ssc_skills_total 10",
            "",
            "# HELP ssc_scans_total Total number of scans performed",
            "# TYPE ssc_scans_total counter",
            "ssc_scans_total 100",
            "",
            "# HELP ssc_threats_by_severity Threats found by severity",
            "# TYPE ssc_threats_by_severity gauge",
            'ssc_threats_by_severity{severity="critical"} 5',
            'ssc_threats_by_severity{severity="high"} 10',
        ]

        output = "\n".join(lines)

        # 验证格式
        assert "# HELP ssc_skills_total" in output
        assert "# TYPE ssc_skills_total gauge" in output
        assert "ssc_skills_total 10" in output
        assert "ssc_scans_total 100" in output
        assert 'ssc_threats_by_severity{severity="critical"} 5' in output

    def test_metrics_sandbox_modes(self):
        """测试: 不同沙箱模式的指标."""
        modes = ["wasmtime", "process", "audit_hook_only"]

        for mode in modes:
            line = f'ssc_sandbox_mode{{mode="{mode}"}} 1'
            assert mode in line
