"""SSC 数据加载器 — 读取 .index.json / .usage.json / SQLite 缓存."""

from __future__ import annotations

import json
import sqlite3
import shutil
import json as _json
import time
from pathlib import Path
from typing import Any

from ssc.catalog import read_catalog
from ssc.config import get_config
from ssc.models import SkillMeta
from ssc.utils import get_logger

logger = get_logger("loader")


# ───────────────────── Index 加载 ─────────────────────

def load_index() -> list[SkillMeta]:
    """加载 .index.json，返回 SkillMeta 列表."""
    cfg = get_config()
    if not cfg.index_path.exists():
        logger.warning(f".index.json 不存在: {cfg.index_path}")
        return []

    data = read_catalog(cfg.index_path)
    skills: list[SkillMeta] = []
    for entry in data["skills"]:
        skills.append(SkillMeta(
            name=entry.get("name", ""),
            category=entry.get("category", "uncategorized"),
            path=entry["path"].replace("\\", "/"),
            description=entry.get("description", ""),
            tags=entry.get("tags", []),
            use_count=entry.get("use_count", 0),
            view_count=entry.get("view_count", 0),
            patch_count=entry.get("patch_count", 0),
            last_used_at=entry.get("last_used_at"),
            desc_quality=entry.get("desc_quality", 0),
            has_scripts=entry.get("has_scripts", False),
            has_executable=entry.get("has_executable", False),
            freedom=entry.get("freedom", "medium"),
        ))
    logger.info(f"加载 {len(skills)} 个 skill")
    return skills


def load_usage() -> dict[str, Any]:
    """加载 .usage.json."""
    cfg = get_config()
    if not cfg.usage_path.exists():
        return {}
    return json.loads(cfg.usage_path.read_text("utf-8"))


def find_skill_by_name(skills: list[SkillMeta], name: str) -> SkillMeta | None:
    """按名称查找 skill（精确匹配）."""
    for s in skills:
        if s.name == name:
            return s
    return None


def filter_skills(
    skills: list[SkillMeta],
    *,
    category: str | None = None,
    has_scripts: bool | None = None,
    min_use_count: int | None = None,
    search: str | None = None,
) -> list[SkillMeta]:
    """多条件过滤 skill.

    Args:
        skills: 待过滤的 skill 列表.
        category: 按分类过滤.
        has_scripts: 按是否有脚本过滤.
        min_use_count: 最低使用次数.
        search: 名称/描述模糊搜索.

    Returns:
        过滤后的 skill 列表.
    """
    result = skills
    if category:
        result = [s for s in result if s.category == category]
    if has_scripts is not None:
        result = [s for s in result if s.has_scripts == has_scripts]
    if min_use_count is not None:
        result = [s for s in result if s.use_count >= min_use_count]
    if search:
        q = search.lower()
        result = [s for s in result if q in s.name.lower() or q in s.description.lower()]
    return result


# ───────────────────── SQLite 缓存 ─────────────────────

def init_db() -> sqlite3.Connection:
    """初始化 SQLite 数据库（WAL 模式）.

    Returns:
        数据库连接（check_same_thread=False）
    """
    cfg = get_config()
    cfg.ensure_dirs()
    conn = sqlite3.connect(str(cfg.db_path), check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")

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

        CREATE TABLE IF NOT EXISTS web_tokens (
            token       TEXT PRIMARY KEY,
            created_at  REAL NOT NULL,
            last_used   REAL DEFAULT 0,
            description TEXT DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_history_name
            ON scan_history(skill_name);
        CREATE INDEX IF NOT EXISTS idx_history_time
            ON scan_history(scanned_at);
        CREATE INDEX IF NOT EXISTS idx_cache_hash
            ON scan_cache(file_hash);

        CREATE TABLE IF NOT EXISTS feedback (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_name  TEXT NOT NULL,
            verdict     TEXT NOT NULL CHECK(verdict IN ('relevant', 'irrelevant')),
            query_text  TEXT DEFAULT '',
            source      TEXT DEFAULT 'cli' CHECK(source IN ('cli', 'web')),
            created_at  REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_feedback_skill ON feedback(skill_name);

        CREATE TABLE IF NOT EXISTS watch_state (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            report_json TEXT NOT NULL
        );
    """)
    conn.commit()

    # 迁移：旧 schema 的 feedback 表可能有 query 列而非 query_text，且缺 source 列
    _migrate_feedback_schema(conn)

    logger.info(f"SQLite 数据库就绪: {cfg.db_path}")
    return conn


def _migrate_feedback_schema(conn: sqlite3.Connection) -> None:
    """迁移 feedback 表：旧 schema (query) → 新 schema (query_text + source)."""
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(feedback)").fetchall()}
    except Exception:
        return  # feedback 表不存在

    if not cols:
        return

    # 旧 schema 有 query 列但没有 query_text
    if "query" in cols and "query_text" not in cols:
        conn.execute("ALTER TABLE feedback RENAME COLUMN query TO query_text")
        conn.commit()
        logger.info("feedback 迁移: query → query_text")

    # 缺少 source 列
    if "source" not in cols:
        conn.execute("ALTER TABLE feedback ADD COLUMN source TEXT DEFAULT 'cli' CHECK(source IN ('cli', 'web'))")
        conn.commit()
        logger.info("feedback 迁移: 添加 source 列")


def get_cached_scan(conn: sqlite3.Connection, skill_name: str) -> dict[str, Any] | None:
    """查询扫描缓存."""
    row = conn.execute(
        "SELECT result_json FROM scan_cache WHERE skill_name = ?",
        (skill_name,),
    ).fetchone()
    if row:
        return json.loads(row[0])
    return None


def put_cached_scan(
    conn: sqlite3.Connection,
    skill_name: str,
    file_hash: str,
    result: dict[str, Any],
) -> None:
    """写入扫描缓存.

    Args:
        conn: SQLite 连接.
        skill_name: skill 名称（主键）.
        file_hash: 文件目录哈希（用于增量判断）.
        result: 扫描结果字典.
    """
    conn.execute(
        """INSERT OR REPLACE INTO scan_cache
           (skill_name, file_hash, result_json, scanned_at)
           VALUES (?, ?, ?, ?)""",
        (skill_name, file_hash, json.dumps(result, ensure_ascii=False), time.time()),
    )
    conn.commit()


def add_scan_history(
    conn: sqlite3.Connection,
    skill_name: str,
    status: str,
    critical: int = 0,
    high: int = 0,
    medium: int = 0,
    low: int = 0,
    duration: float = 0.0,
    error: str = "",
) -> None:
    """写入扫描历史记录.

    Args:
        conn: SQLite 连接.
        skill_name: skill 名称.
        status: 扫描状态（passed/failed/error/timeout）.
        critical/high/medium/low: 各级别问题数.
        duration: 扫描耗时秒数.
        error: 错误信息.
    """
    conn.execute(
        """INSERT INTO scan_history
           (skill_name, status, critical, high, medium, low, scanned_at, duration, error)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (skill_name, status, critical, high, medium, low, time.time(), duration, error),
    )
    conn.commit()


def get_scan_history(
    conn: sqlite3.Connection,
    skill_name: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """查询扫描历史.

    Args:
        conn: SQLite 连接.
        skill_name: 按 skill 名称过滤（None 表示全部）.
        limit: 最大返回条数.

    Returns:
        历史记录列表（按时间倒序）.
    """
    if skill_name:
        rows = conn.execute(
            "SELECT * FROM scan_history WHERE skill_name = ? ORDER BY scanned_at DESC LIMIT ?",
            (skill_name, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM scan_history ORDER BY scanned_at DESC LIMIT ?",
            (limit,),
        ).fetchall()

    columns = [d[0] for d in conn.execute("SELECT * FROM scan_history LIMIT 0").description]
    return [dict(zip(columns, row)) for row in rows]


def get_watch_report(conn: sqlite3.Connection) -> dict | None:
    """Read the last explicitly run watch cycle, if present."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='watch_state'").fetchone():
        return None
    row = conn.execute("SELECT report_json FROM watch_state WHERE id=1").fetchone()
    return json.loads(row[0]) if row else None


def save_watch_report(conn: sqlite3.Connection, report: dict) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO watch_state (id, report_json) VALUES (1, ?)",
        (json.dumps(report, ensure_ascii=False),),
    )
    conn.commit()


def add_feedback(conn, skill_name, verdict, query_text='', source='cli') -> None:
    """写入路由反馈."""
    conn.execute(
        'INSERT INTO feedback (skill_name, verdict, query_text, source, created_at) VALUES (?, ?, ?, ?, ?)',
        (skill_name, verdict, query_text, source, time.time())
    )
    conn.commit()


def get_feedback_stats(conn, skill_name=None) -> dict:
    """获取反馈统计."""
    if skill_name:
        rows = conn.execute('SELECT verdict, COUNT(*) FROM feedback WHERE skill_name = ? GROUP BY verdict', (skill_name,)).fetchall()
    else:
        rows = conn.execute('SELECT verdict, COUNT(*) FROM feedback GROUP BY verdict').fetchall()
    return dict(rows)


def cleanup_old_data(conn, retention_days=90, archive_dir=None) -> dict:
    """清理超过保留期的 scan_history 和 feedback 数据.

    Args:
        conn: SQLite 连接
        retention_days: 保留天数（默认90）
        archive_dir: 归档目录（默认 data/archive/）

    Returns:
        {archived_history: N, archived_feedback: N, vacuum: bool}
    """
    cfg = get_config()
    if archive_dir is None:
        archive_dir = cfg.data_dir / 'archive'
    archive_dir.mkdir(parents=True, exist_ok=True)

    cutoff = time.time() - (retention_days * 86400)
    result = {'archived_history': 0, 'archived_feedback': 0, 'vacuum': False}

    # 归档旧 scan_history
    rows = conn.execute(
        'SELECT * FROM scan_history WHERE scanned_at < ? ORDER BY scanned_at',
        (cutoff,)
    ).fetchall()
    if rows:
        columns = [d[0] for d in conn.execute('SELECT * FROM scan_history LIMIT 0').description]
        archive_file = archive_dir / f'scan_history_{int(time.time())}.json'
        archive_file.write_text(_json.dumps(
            [dict(zip(columns, r)) for r in rows], ensure_ascii=False, indent=2
        ), 'utf-8')
        conn.execute('DELETE FROM scan_history WHERE scanned_at < ?', (cutoff,))
        conn.commit()
        result['archived_history'] = len(rows)

    # 归档旧 feedback
    rows = conn.execute(
        'SELECT * FROM feedback WHERE created_at < ? ORDER BY created_at',
        (cutoff,)
    ).fetchall()
    if rows:
        columns = [d[0] for d in conn.execute('SELECT * FROM feedback LIMIT 0').description]
        archive_file = archive_dir / f'feedback_{int(time.time())}.json'
        archive_file.write_text(_json.dumps(
            [dict(zip(columns, r)) for r in rows], ensure_ascii=False, indent=2
        ), 'utf-8')
        conn.execute('DELETE FROM feedback WHERE created_at < ?', (cutoff,))
        conn.commit()
        result['archived_feedback'] = len(rows)

    return result


def vacuum_db(conn: sqlite3.Connection) -> None:
    """在无未提交事务的连接上压缩文件数据库，由 SQLite 管理锁和日志。"""
    db_path = conn.execute("PRAGMA database_list").fetchone()[2]
    if db_path:
        conn.execute("VACUUM")
