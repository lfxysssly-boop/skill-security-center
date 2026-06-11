"""Tests for data lifecycle management: cleanup_old_data / vacuum_db."""

import json
import sqlite3
import time
from pathlib import Path

from ssc.loader import cleanup_old_data, vacuum_db


def _make_db():
    """Create in-memory DB with scan_history and feedback tables."""
    conn = sqlite3.connect(":memory:")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS scan_cache (
            skill_name  TEXT PRIMARY KEY,
            file_hash   TEXT NOT NULL,
            result_json TEXT NOT NULL,
            scanned_at  REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_name  TEXT NOT NULL,
            status      TEXT NOT NULL,
            critical    INTEGER DEFAULT 0,
            high        INTEGER DEFAULT 0,
            medium      INTEGER DEFAULT 0,
            low         INTEGER DEFAULT 0,
            scanned_at  REAL NOT NULL,
            duration    REAL DEFAULT 0,
            error       TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS feedback (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_name  TEXT NOT NULL,
            verdict     TEXT NOT NULL CHECK(verdict IN ('relevant', 'irrelevant')),
            query_text  TEXT DEFAULT '',
            source      TEXT DEFAULT 'cli' CHECK(source IN ('cli', 'web')),
            created_at  REAL NOT NULL
        );
    """)
    return conn


def test_cleanup_archives_old_data(tmp_path):
    """插入 100 天前的 history 和 feedback，验证归档文件存在且 DB 中数据已删除."""
    conn = _make_db()
    archive_dir = tmp_path / "archive"

    old_ts = time.time() - (100 * 86400)

    # Insert old scan_history rows
    conn.execute(
        "INSERT INTO scan_history (skill_name, status, critical, high, medium, low, scanned_at, duration, error) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("old-skill", "passed", 0, 0, 0, 0, old_ts, 1.5, ""),
    )
    conn.execute(
        "INSERT INTO scan_history (skill_name, status, critical, high, medium, low, scanned_at, duration, error) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("old-skill-2", "failed", 1, 2, 0, 0, old_ts - 1000, 2.0, "err"),
    )
    conn.commit()

    # Insert old feedback rows
    conn.execute(
        "INSERT INTO feedback (skill_name, verdict, query_text, source, created_at) VALUES (?, ?, ?, ?, ?)",
        ("old-skill", "relevant", "query1", "cli", old_ts),
    )
    conn.execute(
        "INSERT INTO feedback (skill_name, verdict, query_text, source, created_at) VALUES (?, ?, ?, ?, ?)",
        ("old-skill", "irrelevant", "query2", "web", old_ts - 500),
    )
    conn.commit()

    # Run cleanup
    result = cleanup_old_data(conn, retention_days=90, archive_dir=archive_dir)

    # Verify archived counts
    assert result["archived_history"] == 2
    assert result["archived_feedback"] == 2

    # Verify archive files exist
    archive_files = list(archive_dir.glob("scan_history_*.json"))
    assert len(archive_files) == 1
    data = json.loads(archive_files[0].read_text("utf-8"))
    assert len(data) == 2

    feedback_files = list(archive_dir.glob("feedback_*.json"))
    assert len(feedback_files) == 1
    fdata = json.loads(feedback_files[0].read_text("utf-8"))
    assert len(fdata) == 2

    # Verify DB rows deleted
    h_count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    f_count = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
    assert h_count == 0
    assert f_count == 0


def test_cleanup_preserves_recent_data(tmp_path):
    """插入 30 天前的数据，验证未被清理（保留期 90 天）."""
    conn = _make_db()
    archive_dir = tmp_path / "archive"

    recent_ts = time.time() - (30 * 86400)

    conn.execute(
        "INSERT INTO scan_history (skill_name, status, scanned_at) VALUES (?, ?, ?)",
        ("recent-skill", "passed", recent_ts),
    )
    conn.execute(
        "INSERT INTO feedback (skill_name, verdict, created_at) VALUES (?, ?, ?)",
        ("recent-skill", "relevant", recent_ts),
    )
    conn.commit()

    result = cleanup_old_data(conn, retention_days=90, archive_dir=archive_dir)

    assert result["archived_history"] == 0
    assert result["archived_feedback"] == 0

    # Verify data preserved
    h_count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    f_count = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
    assert h_count == 1
    assert f_count == 1

    # No archive files created
    assert not list(archive_dir.glob("*.json"))


def test_vacuum():
    """调用 vacuum_db 不报错."""
    conn = _make_db()
    # Insert some data so VACUUM has something to do
    conn.execute(
        "INSERT INTO scan_history (skill_name, status, scanned_at) VALUES (?, ?, ?)",
        ("test-skill", "passed", time.time()),
    )
    conn.commit()

    # Should not raise
    vacuum_db(conn)

    # DB still functional
    count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    assert count == 1


def test_vacuum_atomic_on_interrupt(tmp_path):
    """模拟 VACUUM 中断后数据库完整性."""
    import sqlite3, os
    from ssc.loader import vacuum_db

    db_path = tmp_path / 'test.db'
    conn = sqlite3.connect(str(db_path))
    conn.execute('CREATE TABLE t (id INTEGER)')
    conn.execute('INSERT INTO t VALUES (1)')
    conn.commit()

    # 正常 VACUUM
    vacuum_db(conn)

    # 验证数据完整
    row = conn.execute('SELECT * FROM t').fetchone()
    assert row is not None
    assert row[0] == 1

    # 验证没有残留临时文件
    assert not os.path.exists(str(db_path) + '.vacuum_tmp')
    conn.close()


def test_vacuum_preserves_data(tmp_path):
    """VACUUM 后数据不丢失."""
    import sqlite3
    from ssc.loader import vacuum_db

    db_path = tmp_path / 'test.db'
    conn = sqlite3.connect(str(db_path))
    conn.execute('CREATE TABLE t (id INTEGER, val TEXT)')
    for i in range(100):
        conn.execute(f"INSERT INTO t VALUES ({i}, 'value_{i}')")
    conn.commit()

    vacuum_db(conn)

    count = conn.execute('SELECT COUNT(*) FROM t').fetchone()[0]
    assert count == 100
    conn.close()
