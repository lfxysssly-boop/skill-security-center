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

    findings = []
    errors = []
    files_scanned = 0
    for path in sorted(skill_dir.rglob("*.py")):
        relative = path.relative_to(skill_dir)
        if (any(part in SKIP_DIRS for part in relative.parts) or path.name in SKIP_FILES
                or path.is_symlink() or not path.is_file()):
            continue
        try:
            findings.extend(_scan_single_file(str(path), skill_dir))
            files_scanned += 1
        except Exception:
            errors.append(relative.as_posix())

    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNDEFINED": 3}
    findings.sort(key=lambda x: severity_order.get(x["severity"], 99))
    return {
        "available": True,
        "findings": findings,
        "files_scanned": files_scanned,
        "errors": errors,
        "critical": 0,
        "high": sum(f["severity"] == "HIGH" for f in findings),
        "medium": sum(f["severity"] == "MEDIUM" for f in findings),
        "low": sum(f["severity"] == "LOW" for f in findings),
    }


def _scan_single_file(filepath: str, skill_dir: Path) -> list:
    """Read Bandit's public result and skip APIs; never include source snippets."""
    manager = bandit_manager.BanditManager(bandit_config.BanditConfig(), agg_type="file")
    manager.discover_files([filepath], None)
    manager.run_tests()
    if manager.get_skipped():
        raise ValueError("Bandit did not analyze the file")

    relative = Path(filepath).relative_to(skill_dir).as_posix()
    findings = []
    for issue in manager.get_issue_list():
        item = issue.as_dict(with_code=False)
        findings.append({
            "file": relative,
            "line": item["line_number"] or 0,
            "rule": item["test_id"],
            "rule_name": item["test_name"],
            "severity": item["issue_severity"],
            "confidence": item["issue_confidence"],
            "description": item["issue_text"],
            "depth": "ast",
        })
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

    if result.get("errors"):
        lines.append(f"⚠️ {len(result['errors'])} 个文件未能完成分析")
    if not result["findings"]:
        lines.append("没有可报告的发现；请核对实际读取文件数与错误")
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
    high = result.get("high", 0)
    if high > 0:
        lines.append(f"⛔ 建议: {high} 个高危问题，不建议安装")
    elif total > 0:
        lines.append(f"⚠️ 建议: {total} 个问题，谨慎评估")
    else:
        lines.append("无发现不等于安全")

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
