"""SSC 通用工具 — 原子写入、JSON 解析、日志、哈希."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any
import contextvars
import uuid as _uuid

# Trace ID for correlating log entries across a single request/operation
_trace_id_var: contextvars.ContextVar[str] = contextvars.ContextVar('trace_id', default='')

def set_trace_id(trace_id: str = '') -> str:
    if not trace_id:
        trace_id = _uuid.uuid4().hex[:8]
    _trace_id_var.set(trace_id)
    return trace_id

def get_trace_id() -> str:
    return _trace_id_var.get()


# ───────────────────── 日志 ─────────────────────

_logger: logging.Logger | None = None
_log_lock = threading.Lock()


class _JsonFormatter(logging.Formatter):
    """结构化 JSON 日志格式器."""

    def format(self, record: logging.LogRecord) -> str:
        import datetime
        tid = _trace_id_var.get("")
        log_entry = {
            "timestamp": datetime.datetime.fromtimestamp(
                record.created
            ).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "module": record.module,
        }
        if tid:
            log_entry["trace_id"] = tid
        return json.dumps(log_entry, ensure_ascii=False)




class _TraceIdFilter(logging.Filter):
    """Inject trace_id into log records."""
    def filter(self, record):
        record.trace_id = _trace_id_var.get("")
        return True

def get_logger(name: str = "ssc") -> logging.Logger:
    """获取或创建 SSC 日志器（线程安全单例）."""
    global _logger
    if _logger is not None:
        return _logger
    with _log_lock:
        if _logger is not None:
            return _logger
        from ssc.config import get_config
        cfg = get_config()

        logger = logging.getLogger(name)
        logger.setLevel(logging.DEBUG)
        logger.addFilter(_TraceIdFilter())

        # Console handler（Docker 环境用 JSON 格式，否则人类可读）
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)
        # 检测 Docker 环境
        is_docker = os.path.exists("/.dockerenv") or os.environ.get("SSC_CONTAINER")
        if is_docker:
            ch.setFormatter(_JsonFormatter())
        else:
            ch.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] [%(trace_id)s] %(message)s",
                datefmt="%H:%M:%S",
            ))
        logger.addHandler(ch)

        # File handler（JSON 结构化日志）
        log_path = cfg.data_dir / cfg.log_file
        fh = logging.handlers.RotatingFileHandler(
            str(log_path),
            maxBytes=cfg.log_max_bytes,
            backupCount=cfg.log_backup_count,
            encoding="utf-8",
        )
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_JsonFormatter())
        logger.addHandler(fh)

        _logger = logger
        return logger


# 需要延迟导入避免循环
import logging.handlers  # noqa: E402


# ───────────────────── 原子写入 ─────────────────────

_file_locks: dict[str, threading.Lock] = {}
_file_locks_lock = threading.Lock()
_MAX_FILE_LOCKS = 512


def _get_file_lock(path: str) -> threading.Lock:
    """获取文件级别的锁（每路径一把锁），超出上限时淘汰旧条目."""
    with _file_locks_lock:
        lock = _file_locks.get(path)
        if lock is not None:
            return lock
        if len(_file_locks) >= _MAX_FILE_LOCKS:
            # Evict half the entries (arbitrary order, but bounded growth)
            keys = list(_file_locks)
            for k in keys[:len(keys) // 2]:
                del _file_locks[k]
        _file_locks[path] = threading.Lock()
        return _file_locks[path]


def atomic_write_json(path: Path, data: Any, indent: int = 2) -> None:
    """原子写入 JSON 文件：先写临时文件，再 rename.

    线程安全：同路径的写操作串行化。
    """
    lock = _get_file_lock(str(path))
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            dir=str(path.parent),
            suffix=".tmp",
            prefix=".ssc_",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=indent)
                f.write("\n")
            os.replace(tmp_path, str(path))
        except Exception:
            # 清理临时文件
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise


def atomic_write_text(path: Path, content: str) -> None:
    """原子写入文本文件."""
    lock = _get_file_lock(str(path))
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            dir=str(path.parent),
            suffix=".tmp",
            prefix=".ssc_",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.replace(tmp_path, str(path))
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise


# ───────────────────── JSON 解析 ─────────────────────

def parse_last_json(stdout: str) -> dict[str, Any]:
    """从 Security Gate stdout 中提取最后一个完整 JSON 对象.

    使用 raw_decode 循环找到最后一个有效的 JSON **对象**（dict），
    兼容 stdout 中混入日志/警告/ANSI/数字字面量的情况。
    裸数字、字符串等非 dict 类型会被跳过。
    """
    decoder = json.JSONDecoder()
    idx = 0
    last_obj: dict[str, Any] | None = None
    while idx < len(stdout):
        try:
            obj, end = decoder.raw_decode(stdout, idx)
            if isinstance(obj, dict):
                last_obj = obj
            idx = end
        except json.JSONDecodeError:
            idx += 1
    if last_obj is None:
        raise ValueError(f"No valid JSON object in output ({len(stdout)} chars): {stdout[:500]}")
    return last_obj


# ───────────────────── 哈希 ─────────────────────

# 与 Security Gate 对齐的可扫描文件扩展名和跳过目录
# Import from shared_config to ensure hash consistency with Security Gate.
# Fallback values MUST stay in sync with ssc/gate/shared_config.py manually
# (used when ssc.gate is not importable, e.g. standalone CLI or broken install).
try:
    from ssc.gate.shared_config import SCANNABLE_EXTS, SKIP_DIRS
except ImportError:
    SKIP_DIRS = frozenset({
        ".git", "node_modules", "__pycache__",
        ".venv", "venv", "dist", "build", "registry",
    })
    SCANNABLE_EXTS = frozenset({
        ".py", ".sh", ".md", ".json", ".yaml", ".yml",
        ".txt", ".cfg", ".ini", ".toml", ".conf",
        ".js", ".ts", ".jsx", ".tsx",
        ".html", ".css", ".xml", ".csv",
        ".env", ".example", ".sample",
    })


def resolve_indexed_skill_dir(skills_dir: Path, skill_path: str) -> Path:
    """Resolve an indexed SKILL.md or directory within the configured catalog."""
    root = skills_dir.resolve()
    entry = Path(skill_path.replace("\\", "/"))
    if entry.name == "SKILL.md":
        entry = entry.parent
    directory = (root / entry).resolve()
    marker = directory / "SKILL.md"
    if directory == root or not directory.is_relative_to(root) or marker.is_symlink() or not marker.is_file():
        raise ValueError("Indexed skill directory or SKILL.md not available in the configured catalog")
    return directory


def hash_skill_dir(skill_dir: Path, algo: str = "sha256") -> str:
    """计算 skill 目录哈希，与 Security Gate compute_dir_hash 对齐.

    跳过 SKIP_DIRS 中的子目录，只处理 SCANNABLE_EXTS 中的文件。
    只计算文件内容（不含路径），确保与 Security Gate 身份证 hash 一致。
    """
    h = hashlib.new(algo)
    if not skill_dir.is_dir():
        return f"sha256:{h.hexdigest()[:32]}"

    for f in sorted(skill_dir.rglob("*")):
        # 跳过指定目录
        if any(part in SKIP_DIRS for part in f.relative_to(skill_dir).parts):
            continue
        if f.is_file() and not f.is_symlink() and f.suffix in SCANNABLE_EXTS:
            try:
                h.update(f.read_bytes())
            except (OSError, PermissionError):
                h.update(b"<unreadable>")
    return f"sha256:{h.hexdigest()[:32]}"


# ───────────────────── 技能名校验 ─────────────────────

VALID_NAME_RE = re.compile(r'^[a-zA-Z0-9_-]+$')


def is_valid_skill_name(name: str) -> bool:
    """检查技能名是否合法（字母、数字、连字符、下划线）."""
    from pathlib import PureWindowsPath

    return bool(VALID_NAME_RE.fullmatch(name)) and not PureWindowsPath(f"{name}.json").is_reserved()


# ───────────────────── 零值保护 ─────────────────────

def safe_div(a: float, b: float, default: float = 0.0) -> float:
    """安全除法，避免除零."""
    return a / b if b != 0 else default
