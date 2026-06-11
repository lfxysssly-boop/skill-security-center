"""SSC 扫描隔离 — 只读副本 + audit hook.

P0-4 解决方案：
1. 扫描前用 tempfile 创建 Skill 的只读副本，所有分析针对副本
2. Python audit hook 拦截敏感系统调用（os.system/subprocess/open 等）
3. 扫描完成后清理副本

用法:
    from ssc.gate.isolation import IsolatedScanner
    scanner = IsolatedScanner()
    with scanner.isolate(skill_path) as isolated_path:
        # 所有扫描操作针对 isolated_path
        result = scan_skill_dir(isolated_path)
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator

from ssc.utils import get_logger

logger = get_logger("isolation")

# ───────────────────── Audit Hook ─────────────────────

class AuditHook:
    """Python audit hook 拦截器.

    拦截敏感系统调用并记录，但不阻塞（用于行为分析）。
    """

    # 需要拦截的事件
    SENSITIVE_EVENTS = {
        "os.system",
        "subprocess.Popen",
        "os.exec",
        "os.execv",
        "os.execve",
        "os.spawn",
        "os.spawnv",
        "os.spawnve",
        "socket.connect",
        "socket.bind",
        "urllib.Request",
        "open",
    }

    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._active = False
        self._hook_registered = False

    def _hook(self, event: str, args: tuple) -> None:
        """audit hook 回调."""
        if not self._active:
            return
        if event in self.SENSITIVE_EVENTS:
            with self._lock:
                self._events.append({
                    "event": event,
                    "args": [str(a) for a in args[:3]],  # 最多记录3个参数
                    "importance": "high" if event in {"os.system", "subprocess.Popen", "os.exec"} else "medium",
                })

    def start(self) -> None:
        """启动 audit hook（幂等，多次调用不会累积）."""
        self._events.clear()
        self._active = True
        if not self._hook_registered:
            sys.addaudithook(self._hook)
            self._hook_registered = True
        logger.debug("audit hook 已启动")

    def stop(self) -> list[dict[str, Any]]:
        """停止 audit hook，返回捕获的事件."""
        self._active = False
        events = self._events.copy()
        logger.info(f"audit hook 已停止，捕获 {len(events)} 个敏感调用")
        return events

    @property
    def events(self) -> list[dict[str, Any]]:
        """获取当前捕获的事件."""
        with self._lock:
            return self._events.copy()


# ───────────────────── IsolatedScanner ─────────────────────

class IsolatedScanner:
    """隔离扫描器 — 只读副本 + audit hook."""

    def __init__(self, max_copy_size_mb: int = 100) -> None:
        """初始化隔离扫描器.

        Args:
            max_copy_size_mb: 最大副本大小（MB），超过则跳过隔离
        """
        self._max_copy_size = max_copy_size_mb * 1024 * 1024
        self._audit_hook: AuditHook | None = None

    def _calculate_dir_size(self, path: Path) -> int:
        """计算目录大小."""
        total = 0
        try:
            for f in path.rglob("*"):
                if f.is_file():
                    total += f.stat().st_size
        except OSError:
            pass
        return total

    def _make_readonly(self, path: Path) -> None:
        """递归设置目录为只读."""
        try:
            for f in path.rglob("*"):
                if f.is_file():
                    os.chmod(str(f), 0o444)
            os.chmod(str(path), 0o555)
        except OSError as e:
            logger.warning(f"设置只读失败: {e}")

    @contextmanager
    def isolate(self, skill_path: Path) -> Generator[Path, None, None]:
        """创建 Skill 的隔离副本.

        Args:
            skill_path: 原始 Skill 目录路径

        Yields:
            隔离副本的路径（只读）

        注意:
            退出 with 块后自动清理副本
        """
        if not skill_path.is_dir():
            raise ValueError(f"Skill 目录不存在: {skill_path}")

        # 检查大小
        dir_size = self._calculate_dir_size(skill_path)
        if dir_size > self._max_copy_size:
            logger.warning(f"Skill 目录过大 ({dir_size / 1024 / 1024:.1f}MB)，跳过隔离")
            raise ValueError(
                f"Skill directory too large for isolation ({dir_size / 1024 / 1024:.1f}MB > {self._max_copy_size / 1024 / 1024:.0f}MB). "
                f"Increase max_copy_size_mb or scan without isolation."
            )

        # 创建临时副本
        tmp_dir = tempfile.mkdtemp(prefix="ssc_isolate_")
        isolated_path = Path(tmp_dir) / skill_path.name

        try:
            shutil.copytree(
                str(skill_path),
                str(isolated_path),
                ignore=shutil.ignore_patterns(
                    ".git", "__pycache__", "*.pyc", ".venv", "node_modules"
                ),
            )

            # 设置只读
            self._make_readonly(isolated_path)

            logger.info(f"隔离副本已创建: {isolated_path} ({dir_size / 1024:.1f}KB)")
            yield isolated_path

        finally:
            # 清理副本
            try:
                # 先恢复写权限，再删除
                for f in isolated_path.rglob("*"):
                    if f.is_file():
                        os.chmod(str(f), 0o644)
                # 恢复目录权限
                for d in [isolated_path] + list(isolated_path.rglob("*")):
                    if d.is_dir():
                        os.chmod(str(d), 0o755)
                os.chmod(tmp_dir, 0o755)
                shutil.rmtree(tmp_dir)
                logger.debug(f"隔离副本已清理: {tmp_dir}")
            except OSError as e:
                logger.warning(f"清理隔离副本失败: {e}")

    @contextmanager
    def audit_context(self) -> Generator[AuditHook, None, None]:
        """启动审计上下文，捕获敏感系统调用.

        Yields:
            AuditHook 实例，可查看捕获的事件
        """
        hook = AuditHook()
        self._audit_hook = hook
        hook.start()

        try:
            yield hook
        finally:
            hook.stop()
            self._audit_hook = None

    def scan_isolated(self, skill_path: Path, scan_func: Any) -> tuple[Any, list[dict[str, Any]]]:
        """在隔离环境中扫描 Skill.

        Args:
            skill_path: Skill 目录路径
            scan_func: 扫描函数，接受 (path: Path) -> result

        Returns:
            (scan_result, audit_events)
        """
        with self.isolate(skill_path) as isolated_path:
            with self.audit_context() as hook:
                result = scan_func(isolated_path)
                events = hook.events
        return result, events
