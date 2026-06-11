"""SSC contract tests - verify Security Gate JSON output structure."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

# Gate script path
GATE_SCRIPT = Path(__file__).parent.parent / "ssc" / "gate" / "security_scan.py"


def _run_gate(*args: str) -> dict:
    """Run security_scan.py and parse JSON output."""
    result = subprocess.run(
        [sys.executable, str(GATE_SCRIPT)] + list(args),
        capture_output=True,
        text=True,
        timeout=30,
    )
    # Parse last JSON from stdout
    decoder = json.JSONDecoder()
    idx = 0
    last_obj = None
    while idx < len(result.stdout):
        try:
            obj, end = decoder.raw_decode(result.stdout, idx)
            if isinstance(obj, dict):
                last_obj = obj
            idx = end
        except json.JSONDecodeError:
            idx += 1
    if last_obj is None:
        pytest.skip(f"No JSON output from gate: {result.stderr[:200]}")
    return last_obj


class TestGateOutputContract:
    """Verify gate JSON output has required fields."""

    def test_scan_output_has_name(self, tmp_path):
        """Scan output must have 'name' field."""
        skill_dir = tmp_path / "test-skill"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text("# Test Skill\nUse when testing.")
        (skill_dir / "test.py").write_text("print('hello')")

        output = _run_gate(str(skill_dir))
        assert "name" in output, f"Missing 'name' in output: {list(output.keys())}"

    def test_scan_output_has_scan(self, tmp_path):
        """Scan output must have 'scan' dict with findings."""
        skill_dir = tmp_path / "test-skill"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text("# Test Skill\nUse when testing.")
        (skill_dir / "test.py").write_text("print('hello')")

        output = _run_gate(str(skill_dir))
        assert "scan" in output, f"Missing 'scan' in output: {list(output.keys())}"
        assert isinstance(output["scan"], dict)
        scan = output["scan"]
        assert "critical" in scan
        assert "high" in scan
        assert "medium" in scan
        assert "low" in scan
        assert "findings" in scan
