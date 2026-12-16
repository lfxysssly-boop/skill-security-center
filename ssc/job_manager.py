"""SSC 扫描任务管理器 — 并发控制 + 优先级队列 + 熔断器.

关键设计：
- 全局并发限制（max_workers，默认 3）
- 优先级队列：用户触发的任务优先
- 批处理 vs 单任务超时分离
- 连续失败熔断（circuit_breaker_threshold=5）
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Any, Callable

from ssc.config import get_config
from ssc.models import ScanJob, JobResult, JobState, ScanResult, ScanStatus
from ssc.utils import get_logger

logger = get_logger("job_manager")


class CircuitBreakerOpen(Exception):
    """熔断器打开时抛出."""
    pass


class JobManager:
    """扫描任务管理器.

    线程安全：所有公开方法可在任意线程调用。
    """

    def __init__(
        self, max_workers: int | None = None, _clock=None, _circuit_threshold: int | None = None, *,
        executor: Callable[[ScanJob], ScanResult] | None = None,
    ) -> None:
        """初始化 JobManager.

        Args:
            max_workers: 最大并发 worker 数（默认从配置读取）.
        """
        cfg = get_config()
        self._max_workers = max_workers or cfg.max_workers
        self._batch_timeout = cfg.batch_timeout
        self._single_timeout = cfg.single_scan_timeout
        self._circuit_threshold = _circuit_threshold if _circuit_threshold is not None else cfg.circuit_breaker_threshold
        self._clock = _clock or time.time
        self._executor = executor

        # 优先级队列：(priority, created_at, ScanJob)
        # priority: 0=normal, 1=user-triggered (high)
        # 优先级越高（数值越小）越先执行
        self._queue: queue.PriorityQueue[tuple[int, float, ScanJob]] = queue.PriorityQueue()

        # 结果存储
        self._results: dict[str, JobResult] = {}
        self._results_lock = threading.Lock()

        # 熔断器
        self._consecutive_failures = 0
        self._circuit_lock = threading.Lock()
        self._circuit_open = False
        self._circuit_open_until = 0.0

        # Worker 线程
        self._workers: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self._active_count = 0
        self._active_lock = threading.Lock()

        # 批处理模式
        self._batch_mode = False
        self._batch_start_time = 0.0

    def start(self) -> None:
        """启动 worker 线程."""
        if self._workers:
            return
        for i in range(self._max_workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"ssc-worker-{i}",
                daemon=True,
            )
            t.start()
            self._workers.append(t)
        logger.info(f"JobManager 启动: {self._max_workers} workers")

    def stop(self) -> None:
        """停止所有 worker."""
        self._stop_event.set()
        for t in self._workers:
            t.join(timeout=5)
        self._workers.clear()
        logger.info("JobManager 停止")

    def submit(self, job: ScanJob) -> str:
        """提交扫描任务.

        Returns:
            job_id

        Raises:
            CircuitBreakerOpen: 熔断器打开时
        """
        self._check_circuit()
        self.start()

        with self._results_lock:
            # 检查是否已在队列或运行中
            existing = self._results.get(job.job_id)
            if existing and existing.state in (JobState.QUEUED, JobState.RUNNING):
                logger.debug(f"任务已在队列: {job.skill_name}")
                return job.job_id

            self._results[job.job_id] = JobResult(
                job_id=job.job_id,
                skill_name=job.skill_name,
                state=JobState.QUEUED,
            )

        # priority: user-triggered=0 (最高), normal=1
        priority = 0 if job.priority > 0 else 1
        self._queue.put((priority, job.created_at, job))
        logger.info(f"任务已提交: {job.skill_name} (priority={priority})")
        return job.job_id

    def get_result(self, job_id_or_name: str) -> JobResult | None:
        """获取任务结果."""
        with self._results_lock:
            # 按 job_id 查找
            if job_id_or_name in self._results:
                return self._results[job_id_or_name]
            # 按 skill_name 查找最新
            for r in reversed(list(self._results.values())):
                if r.skill_name == job_id_or_name:
                    return r
        return None

    def get_all_results(self) -> list[JobResult]:
        """获取所有任务结果."""
        with self._results_lock:
            return list(self._results.values())

    @property
    def queue_size(self) -> int:
        """当前队列中等待的任务数."""
        return self._queue.qsize()

    @property
    def active_count(self) -> int:
        """当前正在执行的任务数."""
        with self._active_lock:
            return self._active_count

    @property
    def is_circuit_open(self) -> bool:
        """熔断器是否打开（连续失败超阈值时触发）."""
        with self._circuit_lock:
            if self._circuit_open and self._clock() > self._circuit_open_until:
                self._circuit_open = False
                self._consecutive_failures = 0
                logger.info("熔断器恢复")
            return self._circuit_open

    def run_batch(
        self,
        jobs: list[ScanJob],
        executor: Callable[[ScanJob], ScanResult],
        on_progress: Callable[[int, int, JobResult], None] | None = None,
    ) -> list[JobResult]:
        """批量执行扫描任务（带全局超时和熔断器）.

        Args:
            jobs: 任务列表.
            executor: 执行函数，接收 ScanJob 返回 ScanResult.
            on_progress: 进度回调 (current, total, result).

        Returns:
            所有任务结果列表（与 jobs 等长）.
        """
        self._batch_mode = True
        self._batch_start_time = time.time()
        results: list[JobResult] = []

        for i, job in enumerate(jobs):
            # 全局超时检查
            elapsed = time.time() - self._batch_start_time
            if elapsed > self._batch_timeout:
                logger.error(f"批量扫描全局超时: {elapsed:.0f}s > {self._batch_timeout}s")
                for remaining_job in jobs[i:]:
                    r = JobResult(
                        job_id=remaining_job.job_id,
                        skill_name=remaining_job.skill_name,
                        state=JobState.TIMEOUT,
                        error="batch_timeout",
                    )
                    results.append(r)
                break

            # 熔断检查
            if self.is_circuit_open:
                logger.error("熔断器打开，停止批量扫描")
                for remaining_job in jobs[i:]:
                    r = JobResult(
                        job_id=remaining_job.job_id,
                        skill_name=remaining_job.skill_name,
                        state=JobState.CANCELLED,
                        error="circuit_breaker_open",
                    )
                    results.append(r)
                break

            # 执行单个任务
            job_result = self._execute_single(job, executor)
            results.append(job_result)

            if on_progress:
                on_progress(i + 1, len(jobs), job_result)

        self._batch_mode = False
        return results

    def _execute_single(
        self,
        job: ScanJob,
        executor: Callable[[ScanJob], ScanResult],
    ) -> JobResult:
        """执行单个扫描任务并记录结果.

        Args:
            job: 待执行的扫描任务.
            executor: 执行函数.

        Returns:
            任务执行结果.
        """
        result = JobResult(
            job_id=job.job_id,
            skill_name=job.skill_name,
            state=JobState.RUNNING,
            started_at=time.time(),
        )

        with self._results_lock:
            self._results[job.job_id] = result

        try:
            scan_result = executor(job)
            result.result = scan_result
            result.state = JobState.COMPLETED
            self._record_success()
        except Exception as e:
            result.state = JobState.FAILED
            result.error = str(e)
            self._record_failure()
            logger.error(f"任务失败: {job.skill_name}: {e}")
        finally:
            result.finished_at = time.time()
            result.attempts += 1
            with self._results_lock:
                self._results[job.job_id] = result

        return result

    def _worker_loop(self) -> None:
        """Worker 线程主循环."""
        while not self._stop_event.is_set():
            try:
                priority, created_at, job = self._queue.get(timeout=1)
            except queue.Empty:
                continue

            with self._active_lock:
                self._active_count += 1

            try:
                self._process_job(job)
            finally:
                with self._active_lock:
                    self._active_count -= 1
                self._queue.task_done()

    def _process_job(self, job: ScanJob) -> None:
        """处理单个任务（worker 模式）."""
        result = self._results.get(job.job_id)
        if not result:
            return

        result.state = JobState.RUNNING
        result.started_at = time.time()

        try:
            if self._executor is not None:
                scan_result = self._executor(job)
            else:
                from ssc.scanner import EmbeddedProvider

                scan_result = EmbeddedProvider(timeout=self._single_timeout).audit(job.skill_name)
            result.result = scan_result
            result.state = JobState.COMPLETED
            self._record_success()
        except Exception as e:
            result.state = JobState.FAILED
            result.error = str(e)
            self._record_failure()
        finally:
            result.finished_at = time.time()
            result.attempts += 1

    def _check_circuit(self) -> None:
        """检查熔断器状态."""
        with self._circuit_lock:
            if self._circuit_open:
                if self._clock() > self._circuit_open_until:
                    self._circuit_open = False
                    self._consecutive_failures = 0
                    logger.info("熔断器恢复")
                else:
                    raise CircuitBreakerOpen(
                        f"熔断器打开，{self._circuit_open_until - self._clock():.0f}s 后恢复"
                    )

    def _record_success(self) -> None:
        """记录成功，重置连续失败计数."""
        with self._circuit_lock:
            self._consecutive_failures = 0

    def _record_failure(self) -> None:
        """记录失败，可能触发熔断."""
        with self._circuit_lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._circuit_threshold:
                self._circuit_open = True
                self._circuit_open_until = self._clock() + 60  # 60 秒冷却
                logger.error(
                    f"熔断器触发: 连续 {self._consecutive_failures} 次失败，"
                    f"冷却 60s"
                )
