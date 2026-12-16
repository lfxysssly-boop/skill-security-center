"""A local, explicit operator watch. Status counts never imply skill trust."""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from contextlib import closing

from ssc.alerts import get_alert_store
from ssc.config import Config, get_config
from ssc.loader import get_watch_report, init_db, load_index, save_watch_report
from ssc.models import SkillMeta
from ssc.scanner import CachedScanner, EmbeddedProvider


def catalog_state(cfg: Config) -> tuple[str, list[SkillMeta], str]:
    if not cfg.index_path.is_file():
        return "missing", [], "缺少 .index.json；用 ssc catalog add 登记"
    try:
        skills = load_index()
    except (OSError, ValueError) as exc:
        return "invalid", [], str(exc)
    return ("ready", skills, f"{len(skills)} 个目录条目") if skills else ("empty", [], "索引为空")


def run_cycle(cfg: Config, conn: sqlite3.Connection, scanner: CachedScanner) -> dict:
    state, skills, detail = catalog_state(cfg)
    report = {
        "checked_at": time.time(),
        "state": state,
        "catalog_state": state,
        "catalog_detail": detail,
        "registered": len(skills),
        "scanned": 0,
        "cached": 0,
        "errors": 0,
        "skipped": 0,
        "needs_review": 0,
        "problem_skills": [],
    }
    if state == "ready":
        for skill in skills:
            result = scanner.scan(skill.name, skill.path)
            if result.source == "cache":
                report["cached"] += 1
            elif result.scan.get("files_scanned", 0):
                report["scanned"] += 1
            outcome = result.status.value
            if outcome != "passed":
                field = {"failed": "needs_review", "skipped": "skipped"}.get(outcome, "errors")
                report[field] += 1
                report["problem_skills"].append({"name": skill.name, "status": outcome})
        if report["errors"] or report["skipped"]:
            report["state"] = "incomplete"
        elif report["needs_review"]:
            report["state"] = "needs_review"
        else:
            report["state"] = "completed" if report["scanned"] else "unchanged"

    previous = get_watch_report(conn) or {}
    changed = any(previous.get(key) != report[key] for key in ("state", "problem_skills"))
    if changed and report["state"] in {"incomplete", "needs_review", "invalid"}:
        get_alert_store().emit(
            level="warning",
            message=f"Watch {report['state']}",
            category="scan",
            details=f"Errors: {report['errors']} | Not scanned: {report['skipped']} | Review: {report['needs_review']}",
        )
    save_watch_report(conn, report)
    return report


def cmd_watch(args: argparse.Namespace) -> int:
    if args.interval < 1 or (args.json_output and not args.once):
        print("间隔至少 1 分钟，--json 只用于 --once")
        return 1
    try:
        cfg = get_config()
        provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)
        if not provider.is_available():
            print("内嵌扫描器不可用")
            return 1
        with closing(init_db()) as conn:
            scanner = CachedScanner(provider, conn)
            while True:
                report = run_cycle(cfg, conn, scanner)
                if args.json_output:
                    print(json.dumps(report, ensure_ascii=False))
                else:
                    print(
                        f"增量检查: {report['state']} | 实际扫描 {report['scanned']} | "
                        f"缓存 {report['cached']} | 未扫描 {report['skipped']} | "
                        f"错误 {report['errors']} | 需复核 {report['needs_review']}",
                        flush=True,
                    )
                if args.once:
                    return int(report["state"] not in {"completed", "unchanged"})
                time.sleep(args.interval * 60)
    except KeyboardInterrupt:
        print("已停止本机增量检查")
        return 0
    except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
        print(f"本机增量检查失败：{exc}")
        return 1
