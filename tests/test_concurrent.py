"""SQLite 并发压力测试.

测试多线程并发读写 SQLite 数据库的健壮性。
每个线程使用独立的 sqlite3.Connection 连接同一个数据库文件。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from pathlib import Path

import pytest


# ───────────────────── Fixtures ─────────────────────

_tmp_base = tempfile.mkdtemp(prefix="ssc_concurrent_test_")
DB_PATH = os.path.join(_tmp_base, "ssc_concurrent_test.db")
DATA_DIR = os.path.join(_tmp_base, "ssc_test_data")


@pytest.fixture(autouse=True)
def _setup_env():
    """设置临时环境变量，测试后清理。"""
    # 清理上次残留
    for p in [DATA_DIR, DB_PATH]:
        if os.path.exists(p):
            if os.path.isdir(p):
                shutil.rmtree(p)
            else:
                os.remove(p)

    old_env = os.environ.get("SSC_DATA_DIR")
    os.environ["SSC_DATA_DIR"] = DATA_DIR

    # 重置 config 单例，让它读到新的 env
    from ssc.config import reset_config
    reset_config()

    yield

    # 清理
    for p in [DATA_DIR, DB_PATH]:
        if os.path.exists(p):
            if os.path.isdir(p):
                shutil.rmtree(p)
            else:
                os.remove(p)

    if old_env is not None:
        os.environ["SSC_DATA_DIR"] = old_env
    else:
        os.environ.pop("SSC_DATA_DIR", None)
    reset_config()


def _init_test_db() -> sqlite3.Connection:
    """初始化测试数据库并返回连接."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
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

        CREATE INDEX IF NOT EXISTS idx_history_name
            ON scan_history(skill_name);
        CREATE INDEX IF NOT EXISTS idx_history_time
            ON scan_history(scanned_at);
        CREATE INDEX IF NOT EXISTS idx_cache_hash
            ON scan_cache(file_hash);
    """)
    conn.commit()
    return conn


def _new_conn() -> sqlite3.Connection:
    """为工作线程创建独立连接."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    return conn


# ───────────────────── Tests ─────────────────────


class FakeClock:
    """可控时钟，用于替代 time.time() 消除测试时间依赖."""

    def __init__(self, start: float = 1000.0):
        self._now = start
        self._lock = __import__("threading").Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += seconds


class TestSQLiteConcurrentSameRecord:
    """10 个线程同时写入同一条 scan_cache 记录."""

    def test_sqlite_concurrent_same_record(self):
        num_threads = 10
        writes_per_thread = 50
        skill_name = "concurrent_test_skill"
        file_hash = "abc123def456"

        conn = _init_test_db()

        # 先写入初始记录
        conn.execute(
            """INSERT OR REPLACE INTO scan_cache
               (skill_name, file_hash, result_json, scanned_at)
               VALUES (?, ?, ?, ?)""",
            (skill_name, file_hash, json.dumps({"init": True}), time.time()),
        )
        conn.commit()
        conn.close()

        # 记录每个线程最后写入的 result_json
        last_writes: dict[int, str] = {}
        last_writes_lock = threading.Lock()
        errors: list[Exception] = []
        barrier = threading.Barrier(num_threads)

        def writer(tid: int):
            thread_conn = _new_conn()
            try:
                barrier.wait(timeout=10)
                for i in range(writes_per_thread):
                    result_dict = {
                        "thread_id": tid,
                        "write_idx": i,
                        "timestamp": time.time(),
                        "data": f"thread_{tid}_write_{i}",
                    }
                    result_json = json.dumps(result_dict, ensure_ascii=False)
                    thread_conn.execute(
                        """INSERT OR REPLACE INTO scan_cache
                           (skill_name, file_hash, result_json, scanned_at)
                           VALUES (?, ?, ?, ?)""",
                        (skill_name, file_hash, result_json, time.time()),
                    )
                    thread_conn.commit()
                    with last_writes_lock:
                        last_writes[tid] = result_json
            except Exception as e:
                errors.append(e)
            finally:
                thread_conn.close()

        threads = [threading.Thread(target=writer, args=(tid,)) for tid in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        # 断言：无异常
        assert not errors, f"并发写入发生异常: {errors}"

        # 用独立连接读取最终值
        read_conn = _new_conn()
        row = read_conn.execute(
            "SELECT result_json FROM scan_cache WHERE skill_name = ?",
            (skill_name,),
        ).fetchone()
        read_conn.close()

        assert row is not None, "最终记录应存在"
        final_json_str = row[0]

        # 验证是有效 JSON
        final_dict = json.loads(final_json_str)
        assert "thread_id" in final_dict
        assert "write_idx" in final_dict

        # 验证 checksum 与某个线程的最终写入一致
        final_md5 = hashlib.md5(final_json_str.encode()).hexdigest()
        all_write_md5s = {
            hashlib.md5(v.encode()).hexdigest() for v in last_writes.values()
        }
        assert final_md5 in all_write_md5s, (
            f"最终值的 checksum({final_md5}) 不匹配任何线程的最终写入值"
        )


class TestSQLiteConcurrentHistory:
    """10 个线程同时 insert scan_history，最终 count 应恰好为 500."""

    def test_sqlite_concurrent_history(self):
        num_threads = 10
        inserts_per_thread = 50

        _init_test_db().close()

        errors: list[Exception] = []
        barrier = threading.Barrier(num_threads)

        def inserter(tid: int):
            thread_conn = _new_conn()
            try:
                barrier.wait(timeout=10)
                for i in range(inserts_per_thread):
                    thread_conn.execute(
                        """INSERT INTO scan_history
                           (skill_name, status, critical, high, medium, low,
                            scanned_at, duration, error)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            f"skill_{tid}_{i}",
                            "passed",
                            0, 0, 0, 0,
                            time.time(),
                            0.1,
                            "",
                        ),
                    )
                    thread_conn.commit()
            except Exception as e:
                errors.append(e)
            finally:
                thread_conn.close()

        threads = [threading.Thread(target=inserter, args=(tid,)) for tid in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert not errors, f"并发插入发生异常: {errors}"

        read_conn = _new_conn()
        count = read_conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        read_conn.close()

        assert count == num_threads * inserts_per_thread, (
            f"期望 {num_threads * inserts_per_thread} 条记录，实际 {count} 条"
        )


class TestJobManagerConcurrentSubmit:
    """20 个线程同时 submit ScanJob，验证所有 job 都被记录且无异常."""

    def test_job_manager_concurrent_submit(self):
        from ssc.job_manager import JobManager
        from ssc.models import ScanJob

        clock = FakeClock()
        manager = JobManager(max_workers=2, _clock=clock, _circuit_threshold=1000)
        num_threads = 20

        submitted_ids: list[str] = []
        ids_lock = threading.Lock()
        errors: list[Exception] = []
        barrier = threading.Barrier(num_threads)

        def submitter(tid: int):
            try:
                barrier.wait(timeout=10)
                job = ScanJob(
                    skill_name=f"test_skill_{tid}",
                    skill_path=os.path.join(_tmp_base, f"skill_{tid}"),
                    priority=0,
                )
                job_id = manager.submit(job)
                with ids_lock:
                    submitted_ids.append(job_id)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=submitter, args=(tid,)) for tid in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        # 等待 worker 消费队列
        time.sleep(0.5)  # let worker threads process
        clock.advance(120)  # simulate time past 60s cooldown
        time.sleep(0.5)  # wait for workers to finish
        manager.stop()

        # 断言：无异常
        assert not errors, f"并发提交发生异常: {errors}"

        # 所有 submit 都应返回 job_id
        assert len(submitted_ids) == num_threads, (
            f"期望 {num_threads} 个 job_id，实际 {len(submitted_ids)} 个"
        )

        # 所有 job 都应在 results 中被记录
        all_results = manager.get_all_results()
        recorded_ids = {r.job_id for r in all_results}
        for jid in submitted_ids:
            assert jid in recorded_ids, f"job_id {jid} 未在结果中记录"

        # 验证每个结果的 skill_name 都能对上
        for r in all_results:
            assert r.skill_name.startswith("test_skill_")
