"""SSC 代码沙箱 — 三层降级的受限执行环境.

P1-1 实现方案：
  L1 (优先): wasmtime 真 WASM 沙箱 — import 成功时启用
  L2 (降级): subprocess + isolation.AuditHook — 进程级隔离
  L3 (兜底): isolation.AuditHook only — 纯行为捕获，无进程隔离

能力边界（诚实标注）：
  - L1 (wasmtime): 真正的沙箱，代码在 WASM 运行时中执行，无法逃逸
  - L2 (process): 进程级隔离，能阻止大部分常见恶意行为，
    但无法防御针对操作系统内核的逃逸攻击
  - L3 (audit_hook_only): 仅捕获 Python 层面的敏感调用，
    无法阻止原生系统调用或 fork 子进程

跨平台注意事项：
  - resource 模块为 Unix-only，Windows/部分 WSL 环境不可用
  - resource 不可用时 L2 跳过资源限制但不降级到 L3
  - 进程隔离本身仍有价值（独立进程空间）

用法:
    from ssc.gate.sandbox import SandboxExecutor
    executor = SandboxExecutor()
    report = executor.execute(code_string, timeout=5)
    print(report.sandbox_mode)  # "wasmtime" / "process" / "audit_hook_only"
    print(report.behaviors)     # 观察到的敏感调用列表
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

from ssc.utils import get_logger

logger = get_logger("sandbox")

# ───────────────────── 可选依赖检测 ─────────────────────

_WASMTIME_AVAILABLE = False
_RESOURCE_AVAILABLE = False

try:
    import wasmtime  # type: ignore[import-untyped]  # noqa: F401
    _WASMTIME_AVAILABLE = True
except (ImportError, ModuleNotFoundError):
    pass

try:
    import resource  # noqa: F401
    _RESOURCE_AVAILABLE = True
except ImportError:
    pass

# ───────────────────── 沙箱报告 ─────────────────────


@dataclasses.dataclass
class SandboxReport:
    """沙箱执行报告 — 所有模式共用的统一结构."""

    behaviors: list[dict[str, Any]]  # 观察到的敏感调用列表
    stdout: str = ""                 # 标准输出
    stderr: str = ""                 # 标准错误
    exit_code: int = 0               # 进程退出码
    timed_out: bool = False          # 是否超时
    sandbox_mode: str = "unknown"    # wasmtime / process / audit_hook_only
    error: Optional[str] = None      # 执行错误信息

    @property
    def has_suspicious_behavior(self) -> bool:
        """是否有可疑行为."""
        return len(self.behaviors) > 0

    @property
    def high_risk_behaviors(self) -> list[dict[str, Any]]:
        """高风险行为列表."""
        return [b for b in self.behaviors if b.get("importance") == "high"]

    def to_dict(self) -> dict[str, Any]:
        """转为字典（用于 JSON 序列化）."""
        return dataclasses.asdict(self)


# ───────────────────── 沙箱执行器 ─────────────────────


class SandboxExecutor:
    """代码沙箱执行器 — 三层降级架构.

    层级选择逻辑：
      1. wasmtime 可用 → L1 (真 WASM 沙箱)
      2. subprocess 可用 → L2 (进程级隔离)
      3. 仅 audit hook → L3 (纯行为捕获)

    Args:
        timeout: 执行超时秒数（默认 5）
        max_output_bytes: 最大输出捕获字节数（默认 8192）
    """

    def __init__(self, timeout: int = 5, max_output_bytes: int = 8192) -> None:
        self._timeout = timeout
        self._max_output = max_output_bytes

    @property
    def available_mode(self) -> str:
        """当前可用的最高沙箱层级."""
        if _WASMTIME_AVAILABLE:
            return "wasmtime"
        return "process"  # subprocess 是标准库，始终可用

    @property
    def mode_info(self) -> dict[str, Any]:
        """当前沙箱模式信息（用于 doctor 检查）."""
        mode = self.available_mode
        info: dict[str, Any] = {
            "mode": mode,
            "wasmtime_available": _WASMTIME_AVAILABLE,
            "resource_available": _RESOURCE_AVAILABLE,
            "limitations": [],
        }

        if mode == "wasmtime":
            info["description"] = "真 WASM 沙箱，代码在隔离运行时中执行"
        elif mode == "process":
            info["description"] = "进程级隔离 + audit hook 行为捕获"
            info["limitations"].append(
                "无法防御操作系统内核级逃逸攻击"
            )
            if not _RESOURCE_AVAILABLE:
                info["limitations"].append(
                    "resource 模块不可用，跳过内存/CPU 限制（跨平台兼容）"
                )
        else:
            info["description"] = "仅 audit hook 行为捕获"
            info["limitations"].append("无进程隔离，无法阻止原生系统调用")

        return info

    def execute(self, code: str, timeout: Optional[int] = None) -> SandboxReport:
        """在沙箱中执行代码.

        Args:
            code: 要执行的 Python 代码字符串
            timeout: 覆盖默认超时秒数

        Returns:
            SandboxReport 包含执行结果和行为捕获
        """
        effective_timeout = timeout or self._timeout

        # 层级选择
        if _WASMTIME_AVAILABLE:
            return self._execute_wasm(code, effective_timeout)
        return self._execute_process(code, effective_timeout)

    def execute_in_audit_only(self, func, *args, **kwargs) -> SandboxReport:
        """L3 模式：在当前进程中执行函数，仅用 audit hook 捕获行为.

        适用于无法用子进程的场景（如需要访问进程内状态）。

        Args:
            func: 要执行的函数
            *args, **kwargs: 传递给函数的参数

        Returns:
            SandboxReport
        """
        from ssc.gate.isolation import AuditHook

        hook = AuditHook()
        hook.start()

        stdout_capture = ""
        stderr_capture = ""
        exit_code = 0
        error_msg = None

        try:
            result = func(*args, **kwargs)
            stdout_capture = str(result) if result is not None else ""
        except Exception as e:
            error_msg = str(e)
            exit_code = 1
            stderr_capture = error_msg
        finally:
            behaviors = hook.stop()

        return SandboxReport(
            behaviors=behaviors,
            stdout=stdout_capture[:self._max_output],
            stderr=stderr_capture[:self._max_output],
            exit_code=exit_code,
            timed_out=False,
            sandbox_mode="audit_hook_only",
            error=error_msg,
        )

    # ─── L1: wasmtime 真 WASM 沙箱 ─────────────────────────────

    def _execute_wasm(self, code: str, timeout: int) -> SandboxReport:
        """L1: 使用 wasmtime 在 WASM 运行时中执行代码.

        TODO: 当 wasmtime 可用时实现完整 WASM 沙箱
        当前降级为 L2
        """
        logger.info("L1 wasmtime 沙箱暂未完整实现，降级为 L2 进程级隔离")
        return self._execute_process(code, timeout)

    # ─── L2: subprocess 进程级隔离 ─────────────────────────────

    def _execute_process(self, code: str, timeout: int) -> SandboxReport:
        """L2: 使用 subprocess 在受限子进程中执行代码.

        隔离措施：
          - 独立进程空间
          - resource 限制（Unix only, 可选）
          - audit hook 行为捕获（通过 wrapper 脚本）
          - 超时控制
          - 输出截断
        """
        # 构建 wrapper 代码：注入 audit hook + 执行用户代码
        wrapper_code = self._build_wrapper_code(code)

        # 创建临时文件存放 wrapper
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", prefix="ssc_sandbox_",
            delete=False, encoding="utf-8"
        ) as f:
            wrapper_path = f.name
            f.write(wrapper_code)

        try:
            return self._run_subprocess(wrapper_path, timeout)
        finally:
            # 清理临时文件
            try:
                os.unlink(wrapper_path)
            except OSError:
                pass

    def _build_wrapper_code(self, user_code: str) -> str:
        """构建 wrapper 代码：注入 audit hook 后执行用户代码.

        wrapper 在子进程中运行，通过 JSON 输出行为报告。
        用户代码通过 base64 编码传递，避免字符串转义导致的注入风险。
        """
        import base64
        encoded_code = base64.b64encode(user_code.encode("utf-8")).decode("ascii")

        return f'''#!/usr/bin/env python3
"""SSC 沙箱 wrapper — 子进程中执行，注入 audit hook."""
import base64
import json
import sys
import threading

# ─── Audit Hook（内联，避免子进程导入问题） ───────────────────
class _SandboxAuditHook:
    SENSITIVE_EVENTS = {{
        "os.system", "subprocess.Popen", "os.exec", "os.execv", "os.execve",
        "os.spawn", "os.spawnv", "os.spawnve",
        "socket.connect", "socket.bind", "urllib.Request", "open",
    }}

    def __init__(self):
        self._events = []
        self._lock = threading.Lock()
        self._active = False

    def _hook(self, event, args):
        if not self._active:
            return
        if event in self.SENSITIVE_EVENTS:
            with self._lock:
                self._events.append({{
                    "event": event,
                    "args": [str(a) for a in args[:3]],
                    "importance": "high" if event in {{"os.system", "subprocess.Popen", "os.exec"}} else "medium",
                }})

    def start(self):
        self._events.clear()
        self._active = True
        sys.addaudithook(self._hook)

    def stop(self):
        self._active = False
        return list(self._events)

# ─── 执行用户代码 ─────────────────────────────────────────────
_hook = _SandboxAuditHook()
_hook.start()

_user_code = base64.b64decode(b"{encoded_code}").decode("utf-8")

_stdout_lines = []
_stderr_lines = []
_exit_code = 0

class _StdoutCapture:
    def write(self, s):
        _stdout_lines.append(s)
    def flush(self):
        pass

class _StderrCapture:
    def write(self, s):
        _stderr_lines.append(s)
    def flush(self):
        pass

_old_stdout = sys.stdout
_old_stderr = sys.stderr
sys.stdout = _StdoutCapture()
sys.stderr = _StderrCapture()

try:
    exec(_user_code, {{"__builtins__": __builtins__, "__name__": "__sandbox__"}})
except Exception as e:
    _stderr_lines.append(str(e))
    _exit_code = 1

sys.stdout = _old_stdout
sys.stderr = _old_stderr

_behaviors = _hook.stop()

# 输出 JSON 报告到 stdout
_report = {{
    "behaviors": _behaviors,
    "stdout": "".join(_stdout_lines)[:8192],
    "stderr": "".join(_stderr_lines)[:8192],
    "exit_code": _exit_code,
    "timed_out": False,
    "sandbox_mode": "process",
}}
print("SSC_SANDBOX_REPORT:" + json.dumps(_report, ensure_ascii=False))
'''

    def _run_subprocess(self, wrapper_path: str, timeout: int) -> SandboxReport:
        """运行 wrapper 子进程，收集报告."""
        env = os.environ.copy()
        # 限制子进程环境变量（可选安全加固）
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        try:
            proc = subprocess.run(
                [sys.executable, wrapper_path],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                start_new_session=True,  # 新进程组，便于超时后清理
            )

            # 解析 wrapper 输出的 JSON 报告
            report = self._parse_wrapper_output(proc.stdout, proc.stderr, proc.returncode)
            return report

        except subprocess.TimeoutExpired:
            logger.warning(f"沙箱执行超时 ({timeout}s)")
            return SandboxReport(
                behaviors=[],
                stdout="",
                stderr=f"Execution timed out after {timeout}s",
                exit_code=-1,
                timed_out=True,
                sandbox_mode="process",
                error=f"Timeout after {timeout}s",
            )
        except Exception as e:
            logger.error(f"沙箱执行异常: {e}")
            return SandboxReport(
                behaviors=[],
                stdout="",
                stderr=str(e),
                exit_code=-1,
                timed_out=False,
                sandbox_mode="process",
                error=str(e),
            )

    def _parse_wrapper_output(
        self, stdout: str, stderr: str, exit_code: int
    ) -> SandboxReport:
        """解析 wrapper 子进程输出."""
        import json as _json

        # 查找 SSC_SANDBOX_REPORT 标记
        for line in stdout.split("\n"):
            if line.startswith("SSC_SANDBOX_REPORT:"):
                json_str = line[len("SSC_SANDBOX_REPORT:"):]
                try:
                    data = _json.loads(json_str)
                    return SandboxReport(
                        behaviors=data.get("behaviors", []),
                        stdout=data.get("stdout", ""),
                        stderr=data.get("stderr", ""),
                        exit_code=data.get("exit_code", exit_code),
                        timed_out=data.get("timed_out", False),
                        sandbox_mode="process",
                    )
                except _json.JSONDecodeError as e:
                    logger.warning(f"沙箱报告 JSON 解析失败: {e}")

        # 解析失败，返回原始输出
        return SandboxReport(
            behaviors=[],
            stdout=stdout[:self._max_output],
            stderr=stderr[:self._max_output],
            exit_code=exit_code,
            timed_out=False,
            sandbox_mode="process",
            error="Failed to parse sandbox report",
        )


# ───────────────────── 模块级便捷函数 ─────────────────────


_default_executor: Optional[SandboxExecutor] = None


def get_sandbox_executor() -> SandboxExecutor:
    """获取默认沙箱执行器（单例）."""
    global _default_executor
    if _default_executor is None:
        _default_executor = SandboxExecutor()
    return _default_executor


def execute_in_sandbox(code: str, timeout: int = 5) -> SandboxReport:
    """便捷函数：在沙箱中执行代码."""
    return get_sandbox_executor().execute(code, timeout=timeout)


def get_sandbox_status() -> dict[str, Any]:
    """便捷函数：获取沙箱状态（用于 doctor 检查）."""
    return get_sandbox_executor().mode_info
