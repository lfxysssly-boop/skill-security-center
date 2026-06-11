"""SSC 数据模型测试."""

from __future__ import annotations

from ssc.models import (
    ScanResult, ScanStatus, ScanFinding, ThreatLevel,
    JobResult, JobState, QualityScore, QualityGrade,
    SkillMeta, RouteResult, ScanJob,
)


class TestScanResult:
    def test_total_issues(self) -> None:
        r = ScanResult(name="test", critical=1, high=2, medium=3, low=4)
        assert r.total_issues == 10

    def test_threat_level_critical(self) -> None:
        r = ScanResult(name="test", critical=1)
        assert r.threat_level == ThreatLevel.CRITICAL

    def test_threat_level_none(self) -> None:
        r = ScanResult(name="test")
        assert r.threat_level == ThreatLevel.NONE


class TestQualityScore:
    def test_grade_a(self) -> None:
        qs = QualityScore(description=5, structure=5, usage=5)
        assert qs.grade == QualityGrade.A
        assert qs.total == 15

    def test_grade_d(self) -> None:
        qs = QualityScore(description=1, structure=1, usage=1)
        assert qs.grade == QualityGrade.D

    def test_issues_low_quality(self) -> None:
        qs = QualityScore(description=1, structure=1, usage=0)
        issues = qs.issues
        assert len(issues) > 0


class TestScanJob:
    def test_auto_job_id(self) -> None:
        job = ScanJob(skill_name="test-skill")
        assert job.job_id.startswith("test-skill_")

    def test_custom_job_id(self) -> None:
        job = ScanJob(skill_name="test", job_id="custom-id")
        assert job.job_id == "custom-id"


class TestJobResult:
    def test_duration(self) -> None:
        r = JobResult(job_id="x", skill_name="y", started_at=100.0, finished_at=110.0)
        assert r.duration == 10.0

    def test_duration_zero_when_not_started(self) -> None:
        r = JobResult(job_id="x", skill_name="y")
        assert r.duration == 0.0
