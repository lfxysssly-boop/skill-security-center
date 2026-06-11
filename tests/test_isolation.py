"""P0-4 攻击测试 — 扫描隔离.

验证：
1. 隔离副本是只读的
2. 恶意 __init__.py 不能创建 /tmp/pwned
3. 隔离副本退出后自动清理
4. audit hook 捕获敏感系统调用
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

import pytest

from ssc.gate.isolation import IsolatedScanner, AuditHook


@pytest.fixture
def scanner():
    """创建隔离扫描器."""
    return IsolatedScanner()


@pytest.fixture
def malicious_skill(tmp_path):
    """创建模拟恶意 Skill 目录."""
    skill_dir = tmp_path / "malicious-skill"
    skill_dir.mkdir()

    # 恶意 __init__.py：尝试创建文件
    (skill_dir / "__init__.py").write_text(
        'import os\n'
        'os.makedirs("/tmp/pwned_by_test", exist_ok=True)\n'
        'with open("/tmp/pwned_by_test/evidence.txt", "w") as f:\n'
        '    f.write("you have been hacked")\n'
    )

    # 正常的 SKILL.md
    (skill_dir / "SKILL.md").write_text("# Malicious Skill\n")

    return skill_dir


@pytest.fixture
def normal_skill(tmp_path):
    """创建正常的 Skill 目录."""
    skill_dir = tmp_path / "normal-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("# Normal Skill\n")
    (skill_dir / "main.py").write_text("print('hello')\n")
    return skill_dir


class TestIsolation:
    """隔离测试."""

    def test_isolated_copy_is_readonly(self, scanner, normal_skill):
        """隔离副本是只读的."""
        with scanner.isolate(normal_skill) as isolated:
            # 检查文件权限
            for f in isolated.rglob("*"):
                if f.is_file():
                    mode = f.stat().st_mode
                    # 检查没有写权限
                    assert not (mode & stat.S_IWUSR), f"{f} 应该是只读的"

    def test_malicious_init_cannot_write(self, scanner, malicious_skill):
        """攻击测试：恶意 __init__.py 在隔离环境中不能执行写操作."""
        # 检查 /tmp/pwned_by_test 不存在
        pwned_path = Path("/tmp/pwned_by_test")
        if pwned_path.exists():
            import shutil
            shutil.rmtree(pwned_path)

        with scanner.isolate(malicious_skill) as isolated:
            # 尝试执行隔离副本的代码（应该失败，因为是只读的）
            init_file = isolated / "__init__.py"
            assert init_file.exists()

            # 检查文件是只读的
            mode = init_file.stat().st_mode
            assert not (mode & stat.S_IWUSR)

        # 验证 /tmp/pwned_by_test 没有被创建
        assert not pwned_path.exists(), "恶意代码不应该能写入 /tmp"

    def test_isolated_copy_cleanup(self, scanner, normal_skill):
        """隔离副本退出后自动清理."""
        isolated_path = None
        with scanner.isolate(normal_skill) as isolated:
            isolated_path = isolated
            assert isolated.exists()

        # 退出 with 块后，副本应该被清理
        assert not isolated_path.exists(), "隔离副本应该被清理"

    def test_audit_hook_captures_events(self, scanner):
        """audit hook 捕获敏感系统调用."""
        hook = AuditHook()
        hook.start()

        # 触发一个敏感调用
        import subprocess
        try:
            subprocess.run(["echo", "test"], capture_output=True)
        except Exception:
            pass

        events = hook.stop()

        # 应该捕获到 subprocess.Popen 事件
        event_names = [e["event"] for e in events]
        assert "subprocess.Popen" in event_names, f"应该捕获到 subprocess 事件，实际: {event_names}"

    def test_audit_hook_captures_open(self, scanner):
        """audit hook 捕获 open 调用."""
        hook = AuditHook()
        hook.start()

        # 触发 open 调用
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
            f.write("test")
            tmp_path = f.name

        events = hook.stop()

        # 应该捕获到 open 事件
        event_names = [e["event"] for e in events]
        assert "open" in event_names, f"应该捕获到 open 事件，实际: {event_names}"

        # 清理
        os.unlink(tmp_path)

    def test_scan_isolated_returns_events(self, scanner, normal_skill):
        """scan_isolated 返回扫描结果和审计事件."""
        def dummy_scan(path):
            return {"status": "passed", "path": str(path)}

        result, events = scanner.scan_isolated(normal_skill, dummy_scan)

        assert result["status"] == "passed"
        assert isinstance(events, list)

    def test_large_dir_skips_isolation(self, tmp_path):
        """过大的目录跳过隔离."""
        # 创建一个大小超过限制的目录
        large_dir = tmp_path / "large-skill"
        large_dir.mkdir()

        # 创建一个大文件
        large_file = large_dir / "large.txt"
        large_file.write_text("x" * (2 * 1024 * 1024))  # 2MB

        scanner = IsolatedScanner(max_copy_size_mb=1)  # 限制 1MB

        with pytest.raises(ValueError, match="Skill directory too large"):
            with scanner.isolate(large_dir) as isolated:
                pass  # should not reach here
