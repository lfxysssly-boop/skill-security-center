"""Tests for ssc watch daemon incremental scanning."""

import sqlite3
from unittest.mock import patch, MagicMock

from ssc.models import SkillMeta, ScanResult, ScanStatus


def _make_skill(name="test-skill", skill_dir="test-skill", path="test-skill/SKILL.md"):
    return SkillMeta(name=name, category="test", path=path)


def _make_db():
    """Create in-memory DB with scan_cache table."""
    conn = sqlite3.connect(":memory:")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS scan_cache (
            skill_name  TEXT PRIMARY KEY,
            file_hash   TEXT NOT NULL,
            result_json TEXT NOT NULL,
            scanned_at  REAL NOT NULL
        );
    """)
    return conn


def _make_scan_result(name="test-skill", critical=0, high=0):
    return ScanResult(
        name=name,
        status=ScanStatus.FAILED if (critical > 0 or high > 0) else ScanStatus.PASSED,
        critical=critical,
        high=high,
    )


# ───────────────────── test_watch_single_cycle ─────────────────────

@patch("ssc.cli.get_config")
@patch("ssc.cli.get_uncached_skills")
@patch("ssc.scanner.CachedScanner")
def test_watch_single_cycle(mock_scanner_cls, mock_get_uncached, mock_get_config):
    """未缓存 skill 被扫描."""
    from ssc.cli import _run_watch_cycle

    cfg = MagicMock()
    mock_get_config.return_value = cfg

    skills = [_make_skill("alpha"), _make_skill("beta")]
    mock_get_uncached.return_value = skills

    mock_scanner = MagicMock()
    mock_scanner.scan.side_effect = [
        _make_scan_result("alpha", critical=0, high=0),
        _make_scan_result("beta", critical=1, high=0),
    ]
    mock_scanner_cls.return_value = mock_scanner

    conn = _make_db()
    result = _run_watch_cycle(cfg, conn, MagicMock())

    assert mock_scanner.scan.call_count == 2
    assert len(result) == 2


# ───────────────────── test_watch_all_cached ─────────────────────

@patch("ssc.cli.get_config")
@patch("ssc.cli.get_uncached_skills")
@patch("ssc.scanner.CachedScanner")
def test_watch_all_cached(mock_scanner_cls, mock_get_uncached, mock_get_config):
    """全部已缓存时跳过扫描."""
    from ssc.cli import _run_watch_cycle

    cfg = MagicMock()
    mock_get_config.return_value = cfg

    mock_get_uncached.return_value = []

    mock_scanner = MagicMock()
    mock_scanner_cls.return_value = mock_scanner

    conn = _make_db()
    result = _run_watch_cycle(cfg, conn, MagicMock())

    assert result == []
    mock_scanner.scan.assert_not_called()
