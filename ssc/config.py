"""SSC config manager.

All paths, thresholds, and runtime parameters are managed centrally.
Supports environment variable override (SSC_* prefix).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(key: str, default: str) -> str:
    return os.environ.get(f"SSC_{key}", default)


@dataclass(frozen=True)
class Config:
    """SSC global config (immutable)."""

    skills_dir: Path = field(
        default_factory=lambda: Path(_env(
            "SKILLS_DIR",
            str(Path.home() / ".ssc" / "skills"),
        ))
    )
    data_dir: Path = field(
        default_factory=lambda: Path(_env(
            "DATA_DIR",
            str(Path(__file__).resolve().parent.parent / "data"),
        ))
    )
    db_name: str = "ssc.db"
    web_host: str = _env("WEB_HOST", "127.0.0.1")
    web_port: int = int(_env("WEB_PORT", "18861"))
    web_token_bytes: int = 32
    max_workers: int = int(_env("MAX_WORKERS", "3"))
    single_scan_timeout: int = int(_env("SCAN_TIMEOUT", "300"))
    batch_timeout: int = int(_env("BATCH_TIMEOUT", "7200"))
    circuit_breaker_threshold: int = 5
    bm25_k1: float = 1.5
    bm25_b: float = 0.75
    route_threshold: float = 2.0
    route_top_k: int = 5
    hash_algo: str = "sha256"
    skip_dirs: frozenset[str] = field(
        default_factory=lambda: frozenset({
            ".git", "node_modules", "__pycache__",
            ".mypy_cache", ".pytest_cache", "registry",
        })
    )
    log_file: str = "ssc.log"
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 3

    @property
    def db_path(self) -> Path:
        return self.data_dir / self.db_name

    @property
    def index_path(self) -> Path:
        return self.skills_dir / ".index.json"

    @property
    def usage_path(self) -> Path:
        return self.skills_dir / ".usage.json"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)


_config: Config | None = None


def get_config() -> Config:
    global _config
    if _config is None:
        _config = Config()
        _config.ensure_dirs()
    return _config


def reset_config() -> None:
    global _config
    _config = None
