"""SSC 测试 — /api/jobs/active 端点.

验证该端点只返回 queued/running 状态的任务。
"""

from __future__ import annotations

import json
import threading
import time
from http.server import HTTPServer
from urllib.request import urlopen

import pytest

from ssc.models import JobResult, JobState


# ───────────────────── helpers ─────────────────────

def _make_result(job_id: str, skill_name: str, state: JobState) -> JobResult:
    """创建一个 JobResult."""
    return JobResult(
        job_id=job_id,
        skill_name=skill_name,
        state=state,
    )


# ───────────────────── tests ─────────────────────

class TestActiveJobsEndpoint:
    """测试 /api/jobs/active 端点."""

    def test_active_jobs_endpoint(self):
        """验证 /api/jobs/active 只返回 queued/running 的任务."""
        import ssc.web_server as ws
        from ssc.job_manager import JobManager

        # 创建 JobManager，不启动 worker
        jm = JobManager(max_workers=1)

        # 手动插入不同状态的任务结果
        jm._results["job-queued-1"] = _make_result(
            "job-queued-1", "skill-alpha", JobState.QUEUED,
        )
        jm._results["job-running-1"] = _make_result(
            "job-running-1", "skill-beta", JobState.RUNNING,
        )
        jm._results["job-completed-1"] = _make_result(
            "job-completed-1", "skill-gamma", JobState.COMPLETED,
        )
        jm._results["job-failed-1"] = _make_result(
            "job-failed-1", "skill-delta", JobState.FAILED,
        )
        jm._results["job-timeout-1"] = _make_result(
            "job-timeout-1", "skill-epsilon", JobState.TIMEOUT,
        )
        jm._results["job-cancelled-1"] = _make_result(
            "job-cancelled-1", "skill-zeta", JobState.CANCELLED,
        )

        # 设置全局 _job_manager
        old_jm = ws._job_manager
        ws._job_manager = jm

        try:
            # 启动测试 HTTP 服务器
            server = HTTPServer(("127.0.0.1", 0), ws.SSCRequestHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                # 请求 /api/jobs/active
                url = f"http://127.0.0.1:{port}/api/jobs/active"
                with urlopen(url) as resp:
                    assert resp.status == 200
                    data = json.loads(resp.read().decode("utf-8"))

                # 验证只返回 queued 和 running 的任务
                jobs = data["jobs"]
                assert len(jobs) == 2

                job_ids = {j["job_id"] for j in jobs}
                assert "job-queued-1" in job_ids
                assert "job-running-1" in job_ids

                # 验证返回结构
                for j in jobs:
                    assert "job_id" in j
                    assert "skill_name" in j
                    assert "state" in j
                    assert j["state"] in ("queued", "running")

                # 验证具体的 skill_name
                job_map = {j["job_id"]: j for j in jobs}
                assert job_map["job-queued-1"]["skill_name"] == "skill-alpha"
                assert job_map["job-queued-1"]["state"] == "queued"
                assert job_map["job-running-1"]["skill_name"] == "skill-beta"
                assert job_map["job-running-1"]["state"] == "running"
            finally:
                server.shutdown()
        finally:
            ws._job_manager = old_jm

    def test_active_jobs_empty(self):
        """当没有活跃任务时返回空列表."""
        import ssc.web_server as ws
        from ssc.job_manager import JobManager

        jm = JobManager(max_workers=1)
        # 只插入已完成的任务
        jm._results["job-done"] = _make_result(
            "job-done", "skill-done", JobState.COMPLETED,
        )

        old_jm = ws._job_manager
        ws._job_manager = jm

        try:
            server = HTTPServer(("127.0.0.1", 0), ws.SSCRequestHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                url = f"http://127.0.0.1:{port}/api/jobs/active"
                with urlopen(url) as resp:
                    data = json.loads(resp.read().decode("utf-8"))

                assert data["jobs"] == []
            finally:
                server.shutdown()
        finally:
            ws._job_manager = old_jm

    def test_active_jobs_no_manager(self):
        """当 _job_manager 为 None 时返回空列表."""
        import ssc.web_server as ws

        old_jm = ws._job_manager
        ws._job_manager = None

        try:
            server = HTTPServer(("127.0.0.1", 0), ws.SSCRequestHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                url = f"http://127.0.0.1:{port}/api/jobs/active"
                with urlopen(url) as resp:
                    data = json.loads(resp.read().decode("utf-8"))

                assert data["jobs"] == []
            finally:
                server.shutdown()
        finally:
            ws._job_manager = old_jm
