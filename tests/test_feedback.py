"""Tests for feedback route loop (add_feedback / get_feedback_stats)."""

import sqlite3
import time

from ssc.loader import add_feedback, get_feedback_stats


def _make_db():
    """Create in-memory DB with feedback table (new schema with source)."""
    conn = sqlite3.connect(":memory:")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS feedback (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_name  TEXT NOT NULL,
            verdict     TEXT NOT NULL CHECK(verdict IN ('relevant', 'irrelevant')),
            query_text  TEXT DEFAULT '',
            source      TEXT DEFAULT 'cli' CHECK(source IN ('cli', 'web')),
            created_at  REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_feedback_skill ON feedback(skill_name);
    """)
    return conn


def test_add_and_get_feedback():
    """写入 3 条反馈，验证统计正确."""
    conn = _make_db()

    add_feedback(conn, "alpha", "relevant", "test query 1")
    add_feedback(conn, "alpha", "irrelevant", "test query 2")
    add_feedback(conn, "beta", "relevant", "test query 3")

    stats = get_feedback_stats(conn)
    assert stats["relevant"] == 2
    assert stats["irrelevant"] == 1


def test_feedback_stats_by_skill():
    """按 skill 过滤统计."""
    conn = _make_db()

    add_feedback(conn, "alpha", "relevant", "q1")
    add_feedback(conn, "alpha", "relevant", "q2")
    add_feedback(conn, "alpha", "irrelevant", "q3")
    add_feedback(conn, "beta", "irrelevant", "q4")

    stats_alpha = get_feedback_stats(conn, "alpha")
    assert stats_alpha["relevant"] == 2
    assert stats_alpha["irrelevant"] == 1

    stats_beta = get_feedback_stats(conn, "beta")
    assert "relevant" not in stats_beta
    assert stats_beta["irrelevant"] == 1


def test_feedback_source_field():
    """写入 cli 和 web 两条反馈，验证 source 字段正确."""
    conn = _make_db()

    add_feedback(conn, "gamma", "relevant", "cli query", source="cli")
    add_feedback(conn, "gamma", "irrelevant", "web query", source="web")

    rows = conn.execute(
        "SELECT skill_name, verdict, query_text, source FROM feedback ORDER BY id"
    ).fetchall()

    assert len(rows) == 2
    assert rows[0] == ("gamma", "relevant", "cli query", "cli")
    assert rows[1] == ("gamma", "irrelevant", "web query", "web")
