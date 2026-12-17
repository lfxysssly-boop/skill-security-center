"""SSC 数据模型 — 纯 dataclass，零外部依赖."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ───────────────────── 枚举 ─────────────────────

class ThreatLevel(str, Enum):
    """威胁等级枚举."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class ScanStatus(str, Enum):
    """扫描状态枚举."""
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class JobState(str, Enum):
    """任务状态枚举."""
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class QualityGrade(str, Enum):
    """质量等级枚举."""
    A = "A"
    B = "B"
    C = "C"
    D = "D"


# ───────────────────── Skill ─────────────────────

@dataclass
class SkillMeta:
    """从 .index.json 加载的 skill 元数据."""
    name: str
    category: str
    path: str
    description: str = ""
    tags: list[str] = field(default_factory=list)
    use_count: int = 0
    view_count: int = 0
    patch_count: int = 0
    last_used_at: str | None = None
    desc_quality: int = 0
    has_scripts: bool = False
    has_executable: bool = False
    freedom: str = "medium"

    @property
    def skill_dir(self) -> str:
        """返回 skill 目录路径（去掉 /SKILL.md）."""
        return self.path.rsplit("/SKILL.md", 1)[0] if "/SKILL.md" in self.path else self.path


# ───────────────────── 身份证 ─────────────────────

@dataclass
class IdentityCard:
    """Security Gate 身份证."""
    name: str
    hash: str
    threats: list[dict[str, Any]] = field(default_factory=list)
    threat_level: ThreatLevel = ThreatLevel.NONE
    consistency: str = "ok"
    verified_at: float = field(default_factory=time.time)


# ───────────────────── 扫描结果 ─────────────────────

@dataclass
class ScanFinding:
    """单条扫描发现."""
    rule_id: str = ""
    severity: str = "info"
    message: str = ""
    file: str = ""
    line: int = 0


@dataclass
class ScanResult:
    """Security Gate 扫描结果."""
    name: str
    status: ScanStatus = ScanStatus.PASSED
    scan: dict[str, Any] = field(default_factory=dict)
    hash_check: dict[str, Any] = field(default_factory=dict)
    findings: list[ScanFinding] = field(default_factory=list)
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    layers_used: list[str] = field(default_factory=list)
    scanned_at: float = field(default_factory=time.time)
    source: str = ""  # "cli_json" | "cli_text"

    @property
    def total_issues(self) -> int:
        """所有级别问题总数."""
        return self.critical + self.high + self.medium + self.low

    def summary(self) -> dict[str, Any]:
        """Structured, non-verdict summary shared by CLI and Web readers."""
        reason = self.scan.get("error", "")
        if self.scan.get("files_unreadable"):
            reason = "Some supported files could not be read"
        elif self.scan.get("layer_errors"):
            reason = "Incomplete checks: " + ", ".join(self.scan["layer_errors"])
        elif not reason and self.status == ScanStatus.SKIPPED:
            reason = "No supported code or configuration files were read"
        return {
            "skill": self.name,
            "status": self.status.value,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "total_issues": self.total_issues,
            "files_scanned": self.scan.get("files_scanned", 0),
            "files_unreadable": self.scan.get("files_unreadable", 0),
            "layers_used": self.layers_used,
            "layer_files": self.scan.get("layer_files", {}),
            "layer_errors": self.scan.get("layer_errors", {}),
            "source": self.source,
            "reason": reason,
        }

    @property
    def threat_level(self) -> ThreatLevel:
        """根据问题严重程度推断威胁等级."""
        if self.critical > 0:
            return ThreatLevel.CRITICAL
        if self.high > 0:
            return ThreatLevel.HIGH
        if self.medium > 0:
            return ThreatLevel.MEDIUM
        if self.low > 0:
            return ThreatLevel.LOW
        return ThreatLevel.NONE


# ───────────────────── Job ─────────────────────

@dataclass
class ScanJob:
    """扫描任务."""
    skill_name: str
    skill_path: str = ""
    priority: int = 0  # 0=normal, 1=user-triggered (high)
    created_at: float = field(default_factory=time.time)
    job_id: str = ""

    def __post_init__(self) -> None:
        """自动生成 job_id（若未指定）."""
        if not self.job_id:
            self.job_id = f"{self.skill_name}_{int(self.created_at * 1000)}"

    def __lt__(self, other: "ScanJob") -> bool:
        """Enable PriorityQueue ordering: lower priority number = higher priority."""
        if not isinstance(other, ScanJob):
            return NotImplemented
        return (self.priority, self.created_at) < (other.priority, other.created_at)


@dataclass
class JobResult:
    """任务执行结果."""
    job_id: str
    skill_name: str
    state: JobState = JobState.QUEUED
    result: ScanResult | None = None
    error: str = ""
    started_at: float = 0.0
    finished_at: float = 0.0
    attempts: int = 0

    @property
    def duration(self) -> float:
        """任务执行耗时秒数."""
        if self.started_at and self.finished_at:
            return self.finished_at - self.started_at
        return 0.0


# ───────────────────── 路由 ─────────────────────

@dataclass
class RouteResult:
    """路由器匹配结果."""
    name: str
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    freedom: str = "medium"
    use_count: int = 0
    description: str = ""
    category: str = ""
    path: str = ""
    boost_reason: str = ""


# ───────────────────── 质量 ─────────────────────

@dataclass
class QualityScore:
    """质量评分."""
    description: int = 0
    structure: int = 0
    usage: int = 0

    @property
    def total(self) -> int:
        """三维总分 (0-15)."""
        return self.description + self.structure + self.usage

    @property
    def grade(self) -> QualityGrade:
        """根据总分计算等级 (A/B/C/D)."""
        t = self.total
        if t >= 12:
            return QualityGrade.A
        if t >= 9:
            return QualityGrade.B
        if t >= 6:
            return QualityGrade.C
        return QualityGrade.D

    @property
    def issues(self) -> list[str]:
        """返回所有质量问题."""
        result: list[str] = []
        if self.description < 3:
            result.append(f"description 质量低 ({self.description}/5)")
        if self.structure < 3:
            result.append(f"结构不完整 ({self.structure}/5)")
        if self.usage == 0:
            result.append("从未使用")
        return result
