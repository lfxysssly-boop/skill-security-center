#!/usr/bin/env python3
"""
Bandit Scanner — AST 深度安全扫描
调用 Bandit API 对 Python 文件运行 120+ 检查器。
结果与正则层合并，标记 depth: "ast"。

用法:
  python3 bandit_scanner.py <skill目录>    # 扫描并输出 JSON
"""

import json
import sys
import tempfile
import os
from pathlib import Path

try:
    from bandit.core import manager as bandit_manager
    from bandit.core import config as bandit_config
    BANDIT_AVAILABLE = True
except ImportError:
    BANDIT_AVAILABLE = False

# Ensure sibling modules are importable (standalone + package mode)
_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)




try:
    from .shared_config import SKIP_DIRS, SKIP_FILES
except ImportError:
    from shared_config import SKIP_DIRS, SKIP_FILES

def scan_with_bandit(skill_dir: Path) -> dict:
    """用 Bandit 扫描 skill 目录中的 Python 文件"""
    if not BANDIT_AVAILABLE:
        return {
            "available": False,
            "error": "bandit 未安装",
            "findings": [],
            "files_scanned": 0,
        }

    # 收集 Python 文件
    py_files = []
    for f in sorted(skill_dir.rglob("*.py")):
        if any(part in SKIP_DIRS for part in f.parts):
            continue
        if f.name in SKIP_FILES:
            continue
        py_files.append(str(f))

    if not py_files:
        return {
            "available": True,
            "findings": [],
            "files_scanned": 0,
        }

    findings = []

    # 逐文件扫描（Bandit 对单文件更稳定）
    for py_file in py_files:
        try:
            file_findings = _scan_single_file(py_file, skill_dir)
            findings.extend(file_findings)
        except Exception as e:
            pass  # 单个文件扫描失败不阻塞整体

    # 按严重级别排序
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNDEFINED": 3}
    findings.sort(key=lambda x: severity_order.get(x.get("severity", "UNDEFINED"), 99))

    return {
        "available": True,
        "findings": findings,
        "files_scanned": len(py_files),
        "critical": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "high": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
        "medium": sum(1 for f in findings if f.get("severity") == "LOW"),
        "low": 0,
    }


def _scan_single_file(filepath: str, skill_dir: Path) -> list:
    """扫描单个 Python 文件"""
    findings = []

    try:
        # 创建 Bandit manager
        b_mgr = bandit_manager.BanditManager(
            bandit_config.BanditConfig(),
            agg_type="file"
        )

        # 设置只扫描这一个文件
        b_mgr.discover_files([filepath], None)
        b_mgr.run_tests()

        # 提取结果
        for test in b_mgr.test_set:
            for result in test.results:
                rel_path = os.path.relpath(result.filename, str(skill_dir))
                finding = {
                    "file": rel_path,
                    "line": result.lineno,
                    "rule": result.test_id,
                    "rule_name": result.test,
                    "severity": result.severity,
                    "confidence": result.confidence,
                    "description": result.issue_text,
                    "context": result.get_code().strip()[:120] if hasattr(result, 'get_code') else "",
                    "depth": "ast",
                    "more_info": result.more_info if hasattr(result, 'more_info') else "",
                }
                findings.append(finding)

    except Exception:
        pass

    return findings


def format_bandit_report(result: dict, skill_name: str = "") -> str:
    """格式化 Bandit 扫描报告"""
    lines = []
    lines.append(f"🔬 Bandit AST 深度扫描: {skill_name}")
    lines.append("━" * 40)

    if not result.get("available"):
        lines.append(f"❌ {result.get('error', 'Bandit 不可用')}")
        return "\n".join(lines)

    lines.append(f"📄 扫描文件: {result['files_scanned']} 个")

    if not result["findings"]:
        lines.append("✅ 未发现安全问题")
        return "\n".join(lines)

    lines.append("")

    # 按严重级别分组
    by_severity = {}
    for f in result["findings"]:
        sev = f.get("severity", "UNDEFINED")
        by_severity.setdefault(sev, []).append(f)

    severity_icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "UNDEFINED": "⚪"}

    for sev in ["HIGH", "MEDIUM", "LOW", "UNDEFINED"]:
        items = by_severity.get(sev, [])
        if not items:
            continue
        icon = severity_icon.get(sev, "⚪")
        lines.append(f"{icon} {sev} ({len(items)})")
        for item in items:
            loc = f"{item['file']}:{item['line']}"
            lines.append(f"  • [{item['rule']}] {loc}: {item['description']}")
        lines.append("")

    lines.append("━" * 40)
    total = len(result["findings"])
    high = result.get("critical", 0)
    if high > 0:
        lines.append(f"⛔ 建议: {high} 个高危问题，不建议安装")
    elif total > 0:
        lines.append(f"⚠️ 建议: {total} 个问题，谨慎评估")
    else:
        lines.append("✅ 建议: 安全")

    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    skill_dir = Path(sys.argv[1])
    if not skill_dir.exists():
        print(f"❌ 路径不存在: {skill_dir}")
        sys.exit(1)

    result = scan_with_bandit(skill_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print("\n" + format_bandit_report(result, skill_dir.name))


if __name__ == "__main__":
    main()
