"""SSC 安全扫描器 — 内嵌安全门引擎.

核心设计：
- SecurityGateProvider 协议：未来可替换为 HTTP/gRPC
- EmbeddedProvider：调用内嵌的 ssc.gate.security_scan
- parse_last_json()：鲁棒 JSON 提取，兼容混入日志的输出
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Protocol

from ssc.config import get_config
from ssc.models import ScanResult, ScanStatus, ScanFinding, ThreatLevel
from ssc.utils import get_logger, hash_skill_dir, parse_last_json

logger = get_logger("scanner")


# ───────────────────── Provider 协议 ─────────────────────

class SecurityGateProvider(Protocol):
    """Security Gate 能力契约."""

    def audit(self, skill_name: str) -> ScanResult:
        """单个 skill 审计."""
        ...

    def audit_all(self) -> list[ScanResult]:
        """全量审计."""
        ...

    def scan_path(self, path: Path) -> ScanResult:
        """扫描指定路径（安装前扫描）."""
        ...

    def is_available(self) -> bool:
        """检查 Security Gate 是否可用."""
        ...

    def version(self) -> str:
        """返回 Security Gate 版本信息."""
        ...


# ───────────────────── EmbeddedProvider ─────────────────────

class EmbeddedProvider:
    """通过 subprocess 调用内嵌的 ssc.gate.security_scan."""

    def __init__(self, timeout: int = 300) -> None:
        """初始化 EmbeddedProvider.

        Args:
            timeout: 单次扫描超时秒数.
        """
        self._timeout = timeout
        self._cfg = get_config()
        # 内嵌的 security_scan.py 路径
        self._gate_script = Path(__file__).parent / "gate" / "security_scan.py"

    def _run(self, args: list[str], timeout: int | None = None) -> subprocess.CompletedProcess[str]:
        """执行内嵌的 Security Gate."""
        cmd = [sys.executable, str(self._gate_script)] + args
        effective_timeout = timeout or self._timeout
        logger.debug(f"执行: {' '.join(cmd)} (timeout={effective_timeout}s)")
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=effective_timeout,
        )

    def _parse_scan_result(self, data: dict[str, Any], source: str = "cli_json") -> ScanResult:
        """将 JSON 输出解析为 ScanResult."""
        # 结构校验：必须有 name 和 scan 字段
        if "name" not in data or not isinstance(data.get("scan"), dict):
            raise ValueError(
                f"Invalid scan output structure: missing 'name' or 'scan'. "
                f"Keys: {list(data.keys())}"
            )
        scan = data["scan"]
        findings_raw = scan.get("findings", [])

        findings = []
        for f in findings_raw:
            if isinstance(f, dict):
                findings.append(ScanFinding(
                    rule_id=f.get("rule_id") or f.get("rule") or f.get("id", ""),
                    severity=f.get("severity", "info"),
                    message=f.get("message") or f.get("description", ""),
                    file=f.get("file", ""),
                    line=f.get("line", 0),
                ))

        hash_check = data.get("hash_check", {})
        status = ScanStatus.PASSED
        if scan.get("critical", 0) > 0 or scan.get("high", 0) > 0:
            status = ScanStatus.FAILED

        return ScanResult(
            name=data.get("name", ""),
            status=status,
            scan=scan,
            hash_check=hash_check,
            findings=findings,
            critical=scan.get("critical", 0),
            high=scan.get("high", 0),
            medium=scan.get("medium", 0),
            low=scan.get("low", 0),
            layers_used=scan.get("layers_used", []),
            scanned_at=time.time(),
            source=source,
        )

    def audit(self, skill_name: str) -> ScanResult:
        """单个 skill 审计."""
        logger.info(f"审计: {skill_name}")
        try:
            proc = self._run(["--audit", skill_name, "--json"])
        except subprocess.TimeoutExpired:
            logger.error(f"审计超时: {skill_name}")
            return ScanResult(name=skill_name, status=ScanStatus.TIMEOUT)
        except OSError as e:
            logger.error(f"审计进程崩溃: {skill_name}: {e}")
            return ScanResult(
                name=skill_name,
                status=ScanStatus.ERROR,
                scan={"error": f"subprocess crash: {e}"},
            )

        if proc.returncode != 0 and not proc.stdout.strip():
            logger.error(f"审计失败: {skill_name} (exit={proc.returncode}): {proc.stderr[:200]}")
            return ScanResult(
                name=skill_name,
                status=ScanStatus.ERROR,
                scan={"error": proc.stderr[:500]},
            )

        try:
            data = parse_last_json(proc.stdout)
            return self._parse_scan_result(data, source="cli_json")
        except (ValueError, KeyError) as e:
            logger.error(f"JSON 解析失败: {skill_name}: {e}")
            return ScanResult(
                name=skill_name,
                status=ScanStatus.ERROR,
                scan={"parse_error": str(e), "stdout": proc.stdout[:500]},
            )

    def audit_all(self) -> list[ScanResult]:
        """全量审计（JSON 模式）."""
        logger.info("全量审计开始")
        try:
            proc = self._run(["--audit-all", "--json"], timeout=self._cfg.batch_timeout)
        except subprocess.TimeoutExpired:
            logger.error("全量审计超时")
            return []

        if proc.returncode != 0 and not proc.stdout.strip():
            logger.error(f"全量审计失败: {proc.stderr[:200]}")
            return []

        try:
            data = parse_last_json(proc.stdout)
            results = []
            for entry in data.get("results", []):
                results.append(self._parse_scan_result(entry, source="cli_json"))
            logger.info(f"全量审计完成: {len(results)} 个 skill")
            return results
        except (ValueError, KeyError) as e:
            logger.error(f"全量审计 JSON 解析失败: {e}")
            return []

    def scan_path(self, path: Path) -> ScanResult:
        """扫描指定路径."""
        logger.info(f"扫描路径: {path}")
        try:
            proc = self._run([str(path), "--json"])
        except subprocess.TimeoutExpired:
            return ScanResult(name=str(path), status=ScanStatus.TIMEOUT)

        if proc.returncode != 0 and not proc.stdout.strip():
            return ScanResult(
                name=str(path),
                status=ScanStatus.ERROR,
                scan={"error": proc.stderr[:500]},
            )

        try:
            data = parse_last_json(proc.stdout)
            return self._parse_scan_result(data, source="cli_json")
        except (ValueError, KeyError) as e:
            return ScanResult(
                name=str(path),
                status=ScanStatus.ERROR,
                scan={"parse_error": str(e)},
            )

    def is_available(self) -> bool:
        """检查 Security Gate 脚本是否存在且可执行."""
        script = self._gate_script
        if not script.exists():
            return False
        # 不用 --version（Gate 不支持），直接检查文件存在性
        # 文件存在且可读即可认为可用
        return script.is_file() and os.access(str(script), os.R_OK)

    def version(self) -> str:
        """获取 Security Gate 版本."""
        # 从 security_scan.py 的 docstring 中提取版本信息
        try:
            content = self._gate_script.read_text(encoding="utf-8")
            # 提取第一行作为版本信息
            for line in content.split("\n"):
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith('"""'):
                    return line[:50]
            return "Security Skill Gate v3"
        except Exception:
            return "unknown"


# ───────────────────── 带缓存的扫描器 ─────────────────────

class CachedScanner:
    """带 SQLite 缓存的扫描器代理."""

    def __init__(self, provider: SecurityGateProvider, conn: Any) -> None:
        """初始化带缓存的扫描器.

        Args:
            provider: Security Gate 提供者.
            conn: SQLite 数据库连接.
        """
        self._provider = provider
        self._conn = conn

    def scan(self, skill_name: str, skill_path: str, force: bool = False) -> ScanResult:
        """扫描 skill（带缓存）."""
        from ssc.loader import get_cached_scan, put_cached_scan, add_scan_history

        cfg = get_config()
        full_path = cfg.skills_dir / skill_path.rsplit("/SKILL.md", 1)[0] if "/SKILL.md" in skill_path else cfg.skills_dir / skill_path

        # 计算当前哈希
        current_hash = hash_skill_dir(full_path, cfg.hash_algo)

        # 检查缓存
        if not force:
            cached = get_cached_scan(self._conn, skill_name)
            if cached and cached.get("file_hash") == current_hash:
                logger.info(f"缓存命中: {skill_name}")
                return ScanResult(
                    name=skill_name,
                    status=ScanStatus(cached.get("status", "passed")),
                    scan=cached.get("scan", {}),
                    critical=cached.get("critical", 0),
                    high=cached.get("high", 0),
                    medium=cached.get("medium", 0),
                    low=cached.get("low", 0),
                    layers_used=cached.get("layers_used", []),
                    scanned_at=cached.get("scanned_at", 0),
                    source="cache",
                )

        # 执行扫描
        start = time.time()
        result = self._provider.audit(skill_name)
        duration = time.time() - start

        # 写入缓存
        cache_entry = {
            "name": result.name,
            "status": result.status.value,
            "scan": result.scan,
            "critical": result.critical,
            "high": result.high,
            "medium": result.medium,
            "low": result.low,
            "layers_used": result.layers_used,
            "scanned_at": result.scanned_at,
            "file_hash": current_hash,
        }
        put_cached_scan(self._conn, skill_name, current_hash, cache_entry)

        # 写入历史
        add_scan_history(
            self._conn,
            skill_name=skill_name,
            status=result.status.value,
            critical=result.critical,
            high=result.high,
            medium=result.medium,
            low=result.low,
            duration=duration,
        )

        return result
