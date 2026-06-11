"""SSC 异常恢复注入测试 — 验证熔断器、队列容错、进程崩溃处理."""
from __future__ import annotations

import subprocess
import time
from unittest.mock import patch

import pytest

from ssc.job_manager import JobManager, CircuitBreakerOpen
from ssc.models import (
    JobResult,
    JobState,
    ScanJob,
    ScanResult,
    ScanStatus,
)
from ssc.scanner import EmbeddedProvider

from unittest.mock import MagicMock


# ───────────────────── helpers ─────────────────────

def _make_jobs(n: int) -> list[ScanJob]:
    """创建 n 个不同的 ScanJob，每个有不同的 job_id."""
    return [ScanJob(skill_name=f"skill_{i}") for i in range(n)]


def _ok_executor(job: ScanJob) -> ScanResult:
    """始终成功的 executor."""
    return ScanResult(name=job.skill_name, status=ScanStatus.PASSED)


def _fail_executor(job: ScanJob) -> ScanResult:
    """始终失败（抛异常）的 executor."""
    raise RuntimeError(f"simulated failure for {job.skill_name}")


def _timeout_executor(job: ScanJob) -> ScanResult:
    """始终返回 TIMEOUT 的 executor（不抛异常）."""
    return ScanResult(name=job.skill_name, status=ScanStatus.TIMEOUT)


# ───────────────────── Test 1 ─────────────────────

class TestSingleScanFailureDoesNotBlockQueue:
    """单个扫描失败不应阻塞队列."""

    def test_single_scan_failure_does_not_block_queue(self):
        """5 个任务，第 2 个失败，其余正常完成."""
        fail_skill = "skill_1"  # 第 2 个 job 的 skill_name

        def executor(job: ScanJob) -> ScanResult:
            if job.skill_name == fail_skill:
                raise RuntimeError("boom")
            return ScanResult(name=job.skill_name, status=ScanStatus.PASSED)

        jm = JobManager(max_workers=1)
        jobs = _make_jobs(5)
        results = jm.run_batch(jobs, executor)

        assert len(results) == 5

        # 第 2 个（index=1）应该失败
        assert results[1].state == JobState.FAILED
        assert "boom" in results[1].error

        # 其余 4 个应该完成
        for i, r in enumerate(results):
            if i == 1:
                continue
            assert r.state == JobState.COMPLETED, f"job[{i}] state={r.state}"


# ───────────────────── Test 2 ─────────────────────

class TestSubprocessCrashReturnsError:
    """subprocess 崩溃（OSError）应返回 ERROR ScanResult 而非抛异常."""

    def test_subprocess_crash_returns_error(self):
        """mock subprocess.run 抛出 OSError，验证 audit 返回 ERROR."""
        provider = EmbeddedProvider(timeout=10)

        with patch("ssc.scanner.subprocess.run", side_effect=OSError("process crashed")):
            result = provider.audit("crash_skill")

        assert result.status == ScanStatus.ERROR, f"expected ERROR, got {result.status}"
        assert result.name == "crash_skill"


# ───────────────────── Test 3 ─────────────────────

class TestCircuitBreakerOpensAfterThreshold:
    """连续失败达到阈值后熔断器应打开."""

    def test_circuit_breaker_opens_after_threshold(self):
        """5 次连续失败后，第 6 个 submit 应抛出 CircuitBreakerOpen."""
        jm = JobManager(max_workers=1)

        # 提交 5 个会失败的任务
        for i in range(5):
            job = ScanJob(skill_name=f"fail_{i}")
            try:
                jm.submit(job)
            except CircuitBreakerOpen:
                pytest.fail(f"CircuitBreakerOpen raised on submit #{i+1}, should not happen yet")

        # 手动触发 5 次失败（通过 _execute_single 模拟 worker 处理）
        for i in range(5):
            job = ScanJob(skill_name=f"fail_exec_{i}")
            jm._execute_single(job, _fail_executor)

        # 现在熔断器应该已经打开
        assert jm._consecutive_failures >= 5

        # 第 6 个 submit 应该抛出 CircuitBreakerOpen
        with pytest.raises(CircuitBreakerOpen):
            jm.submit(ScanJob(skill_name="should_be_blocked"))


# ───────────────────── Test 4 ─────────────────────

class TestCircuitBreakerRecovers:
    """熔断器冷却后应自动恢复."""

    def test_circuit_breaker_recovers(self):
        """触发熔断 → 手动重置冷却时间 → 成功提交验证恢复."""
        jm = JobManager(max_workers=1)

        # 触发 5 次连续失败
        for i in range(5):
            jm._execute_single(ScanJob(skill_name=f"fail_{i}"), _fail_executor)

        # 验证熔断器已打开
        assert jm.is_circuit_open
        with pytest.raises(CircuitBreakerOpen):
            jm.submit(ScanJob(skill_name="blocked"))

        # 手动重置冷却时间为过去（模拟冷却期结束）
        jm._circuit_open_until = time.time() - 1

        # 现在提交一个成功任务，应能正常执行
        job = ScanJob(skill_name="recovery_test")
        jm.submit(job)  # 不应抛 CircuitBreakerOpen
        # 通过 _execute_single 验证能正常执行
        result = jm._execute_single(job, _ok_executor)
        assert result.state == JobState.COMPLETED


# ───────────────────── Test 5 ─────────────────────

class TestTimeoutDoesNotTriggerCircuitBreaker:
    """超时（TIMEOUT 状态）不应计入连续失败."""

    def test_timeout_does_not_trigger_circuit_breaker(self):
        """连续 10 个 TIMEOUT 结果，熔断器不应触发."""
        jm = JobManager(max_workers=1)

        # 连续跑 10 个 TIMEOUT 任务
        for i in range(10):
            result = jm._execute_single(
                ScanJob(skill_name=f"timeout_{i}"),
                _timeout_executor,
            )
            assert result.state == JobState.COMPLETED
            assert result.result is not None
            assert result.result.status == ScanStatus.TIMEOUT

        # 熔断器不应打开
        assert not jm.is_circuit_open
        # 连续失败计数应为 0
        assert jm._consecutive_failures == 0


# ───────────────────── Test 6 ─────────────────────

class TestStructuralErrorDoesNotTriggerCircuitBreaker:
    """结构校验错误（合法 JSON 但缺字段）不应触发熔断器."""

    @patch("ssc.scanner.subprocess.run")
    def test_structural_error_does_not_trigger_circuit_breaker(self, mock_run):
        """10 个任务都返回错误结构 JSON，熔断器不应触发."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = '{"valid_json": true, "but": "wrong_structure"}'
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        provider = EmbeddedProvider(timeout=10)

        def executor(job: ScanJob) -> ScanResult:
            return provider.audit(job.skill_name)

        jm = JobManager(max_workers=1)
        jobs = _make_jobs(10)
        results = jm.run_batch(jobs, executor)

        assert len(results) == 10
        for i, r in enumerate(results):
            assert r.state == JobState.COMPLETED, f"job[{i}] state={r.state}"
            assert r.result is not None, f"job[{i}] has no result"
            assert r.result.status == ScanStatus.ERROR, f"job[{i}] status={r.result.status}"

        assert jm.is_circuit_open is False, "Circuit breaker should not open on structural errors"


# ───────────────────── Test 7 ─────────────────────

class TestMissingScanFieldReturnsError:
    """缺少 scan 字段应返回 ERROR 而非静默 PASSED."""

    @patch("ssc.scanner.subprocess.run")
    def test_missing_scan_field_returns_error(self, mock_run):
        """JSON 有 name 但缺 scan 字段，audit 应返回 ERROR."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = '{"name": "test"}'
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        provider = EmbeddedProvider(timeout=10)
        result = provider.audit("test")

        assert result.status == ScanStatus.ERROR, f"expected ERROR, got {result.status}"


# ───────────────────── Test 8 ─────────────────────

class TestWrongTypeScanFieldReturnsError:
    """scan 字段类型错误（非 dict）应返回 ERROR."""

    @patch("ssc.scanner.subprocess.run")
    def test_wrong_type_scan_field_returns_error(self, mock_run):
        """JSON 中 scan 是字符串而非 dict，audit 应返回 ERROR."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = '{"name": "test", "scan": "not_a_dict"}'
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        provider = EmbeddedProvider(timeout=10)
        result = provider.audit("test")

        assert result.status == ScanStatus.ERROR, f"expected ERROR, got {result.status}"
