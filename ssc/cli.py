"""SSC 命令行接口 — 8 个子命令.

用法:
  ssc scan [--skill NAME] [--all] [--force]
  ssc route <query>
  ssc quality [--top N]
  ssc verify <name>
  ssc status
  ssc doctor
  ssc web [--port PORT]
  ssc watch [--interval MINUTES]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

# Windows GBK 编码兼容：强制 stdout 使用 UTF-8
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from ssc.config import get_config
from ssc.utils import get_logger


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan the skills registered in the configured catalog."""
    from ssc.job_manager import JobManager
    from ssc.loader import find_skill_by_name, init_db, load_index
    from ssc.models import ScanJob
    from ssc.scanner import CachedScanner, EmbeddedProvider
    from ssc.utils import is_valid_skill_name

    cfg = get_config()
    logger = get_logger("cli.scan")
    if args.layers and not args.skill and not args.all:
        return _cmd_layers(args)
    if not (args.skill or args.all):
        logger.error("请指定 --skill NAME 或 --all")
        return 1

    try:
        skills = load_index()
    except (OSError, ValueError) as exc:
        logger.error(f"无法读取技能索引: {exc}")
        return 1

    provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)
    if not provider.is_available():
        logger.error("Security Gate 不可用: 内嵌引擎加载失败")
        return 1

    if args.skill:
        skill = find_skill_by_name(skills, args.skill)
        if not skill:
            logger.error(f"Skill 不存在: {args.skill}")
            return 1
        with closing(init_db()) as conn:
            result = CachedScanner(provider, conn).scan(skill.name, skill.path, force=args.force)
        if args.json_output:
            print(json.dumps(result.summary(), ensure_ascii=False))
        else:
            _print_scan_result(result)
        return int(result.status.value != "passed")

    skipped_names = [skill.name for skill in skills if not is_valid_skill_name(skill.name)]
    jobs = [ScanJob(skill_name=s.name, skill_path=s.path) for s in skills if is_valid_skill_name(s.name)]
    if jobs:
        with closing(init_db()) as conn:
            scanner = CachedScanner(provider, conn)
            results = JobManager().run_batch(jobs, lambda job: scanner.scan(
                job.skill_name, job.skill_path, force=args.force,
            ))
    else:
        results = []

    reports = [
        item.result.summary() if item.result is not None else {
            "skill": item.skill_name,
            "status": "timeout" if item.state.value == "timeout" else "error",
            "reason": item.error,
            "files_scanned": 0,
        }
        for item in results
    ]
    passed = sum(row["status"] == "passed" for row in reports)
    failed = sum(row["status"] == "failed" for row in reports)
    skipped = sum(row["status"] == "skipped" for row in reports)
    errors = len(reports) - passed - failed - skipped
    if args.json_output:
        print(json.dumps({
            "results": reports, "passed": passed, "failed": failed,
            "skipped": skipped, "errors": errors, "invalid_names": skipped_names,
        }, ensure_ascii=False))
    else:
        print(f"扫描结果: {len(reports)} 个；通过 {passed}、需复核 {failed}、跳过 {skipped}、错误 {errors}")
        for row in reports:
            reason = f" ({row['reason']})" if row["reason"] else ""
            print(f"   {row['skill']}: {row['status']} | 已读文件 {row['files_scanned']}{reason}")
        if skipped_names:
            print(f"   跳过非法名: {len(skipped_names)}")
        if not reports:
            print("索引没有可扫描的技能。请确认 SSC_SKILLS_DIR 和 .index.json。")
    return int(not reports or bool(skipped_names) or passed != len(reports))


def _print_scan_result(result: Any) -> None:
    """打印单个扫描结果."""
    status_emoji = {
        "passed": "✅",
        "failed": "❌",
        "error": "⚠️",
        "timeout": "⏰",
        "skipped": "➖",
    }
    emoji = status_emoji.get(result.status.value, "❓")
    print(f"{emoji} {result.name}: {result.status.value}")
    if result.total_issues > 0:
        print(f"   C={result.critical} H={result.high} M={result.medium} L={result.low}")
    if result.findings:
        for f in result.findings[:5]:
            print(f"   └─ [{f.severity}] {f.message[:80]}")
    summary = result.summary()
    print(f"   已读代码/配置文件: {summary['files_scanned']}（无法读取: {summary['files_unreadable']}）")
    if summary["reason"]:
        print(f"   {summary['reason']}")
    _print_layer_status(result.layers_used)


def _cmd_layers(args: argparse.Namespace) -> int:
    """Query gate for scanning layer availability."""
    import subprocess as _sp

    try:
        script = Path(__file__).parent / "gate" / "security_scan.py"
        cmd_args = [sys.executable, "-X", "utf8", str(script), "--layers"]
        if getattr(args, "json_output", False):
            cmd_args.append("--json")
        result = _sp.run(
            cmd_args, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            print(result.stdout.strip())
            return 0
        else:
            print(f"Gate --layers failed: {result.stderr[:200]}")
            return 1
    except (_sp.TimeoutExpired, Exception) as e:
        print(f"Gate --layers error: {e}")
        return 1


def _print_layer_status(layers_used: list[str] | None = None) -> None:
    """打印扫描层状态摘要."""
    if layers_used:
        print(f"\n扫描层已使用: {', '.join(layers_used)}")
    else:
        print("\n扫描层已使用: (无)")


def cmd_route(args: argparse.Namespace) -> int:
    """路由子命令."""
    import sqlite3
    from ssc.loader import load_index
    from ssc.router import route, get_feedback_boosts

    cfg = get_config()
    skills = load_index()
    conn = sqlite3.connect(str(cfg.db_path), check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    boosts = get_feedback_boosts(conn)
    results = route(args.query, skills, feedback_boosts=boosts)
    conn.close()

    if getattr(args, "json_output", False):
        import json as _json
        route_results = []
        for r in results:
            route_results.append({"name": r.name, "score": r.score,
                                  "freedom": r.freedom, "description": r.description,
                                  "reasons": r.reasons, "boost_reason": r.boost_reason})
        print(_json.dumps({"results": route_results}, ensure_ascii=False))
    elif not results or results[0].name == "(no match)":
        print("⚠️  无匹配 skill，走默认流程")
        if results and results[0].reasons:
            print(f"   {results[0].reasons[0]}")
    else:
        for i, r in enumerate(results):
            marker = "→" if i == 0 else " "
            boost_mark = " 🚀" if r.boost_reason else ""
            print(
                f"{marker} [{i + 1}] {r.name:<35} "
                f"score={r.score:<6} freedom={r.freedom}{boost_mark}"
            )
            print(f"     {r.description[:80]}")
            print(f"     信号: {', '.join(r.reasons)}")
            if r.boost_reason:
                print(f"     📈 {r.boost_reason}")
    return 0


def cmd_quality(args: argparse.Namespace) -> int:
    """质量评估子命令."""
    from ssc.loader import load_index
    from ssc.quality import evaluate_all, grade_distribution

    cfg = get_config()
    skills = load_index()
    evaluated = evaluate_all(cfg.skills_dir, skills)
    dist = grade_distribution(evaluated)

    top_n = args.top or 10
    if getattr(args, "json_output", False):
        import json as _json
        print(_json.dumps({"total": len(evaluated), "distribution": dist,
                            "bottom": [{"name": e["name"], "score": e["total"],
                                         "grade": e["grade"], "use_count": e["use_count"],
                                         "issues": e["issues"][:3]}
                                        for e in sorted(evaluated, key=lambda x: x["total"])[:top_n]]},
                           ensure_ascii=False))
        return 0

    print("📊 Skill 质量评估报告")
    print("=" * 60)
    print(f"总计: {len(evaluated)} 个 skill")
    print()

    print("📈 等级分布:")
    for g in ["A", "B", "C", "D"]:
        count = dist.get(g, 0)
        bar = "█" * (count // 3)
        print(f"  {g}: {count:4d} {bar}")

    print(f"\n📉 Bottom {top_n} (最需改进):")
    for e in sorted(evaluated, key=lambda x: x["total"])[:top_n]:
        print(
            f"  {e['name']:<40} "
            f"score={e['total']:>2}/15 grade={e['grade']} use={e['use_count']}"
        )
        for issue in e["issues"][:2]:
            print(f"    └─ {issue}")

    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from ssc.local_identity import cmd_verify as verify

    return verify(args)


def cmd_status(args: argparse.Namespace) -> int:
    """List configured catalog and persisted activity; no scan or trust decisions."""
    import ssc
    from ssc.watch import catalog_state

    cfg = get_config()
    state, skills, detail = catalog_state(cfg)
    report = {
        "version": ssc.__version__,
        "catalog_state": state,
        "catalog_detail": detail,
        "skills_count": len(skills),
        "scan_cache": 0,
        "scan_history": 0,
        "latest_watch": None,
    }
    try:
        if cfg.db_path.is_file():
            from ssc.loader import get_watch_report
            from ssc.router import get_feedback_stats

            with closing(sqlite3.connect(cfg.db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
                tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                for table in ("scan_cache", "scan_history"):
                    if table in tables:
                        report[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                report["latest_watch"] = get_watch_report(conn)
                report["feedback"] = get_feedback_stats(conn)
    except (OSError, sqlite3.Error, ValueError) as exc:
        report["data_error"] = str(exc)

    if args.json_output:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(f"SSC {ssc.__version__}")
        print(f"Skills: {len(skills)}")
        print(f"索引: {state}（{detail}）")
        print(f"扫描缓存: {report['scan_cache']} 条")
        print(f"扫描历史: {report['scan_history']} 条")
        print(f"最近 watch: {report['latest_watch']['state'] if report['latest_watch'] else '尚未运行'}")
        if "data_error" in report:
            print(f"无法读取历史：{report['data_error']}")
    return int(state in {"missing", "invalid"} or "data_error" in report)


def _can_import(module_name: str, timeout: int = 10) -> bool:
    """尝试导入模块，超时返回 False（防止 torch 等大包导入挂起）."""
    import subprocess
    try:
        result = subprocess.run(
            [sys.executable, "-c", f"import {module_name}"],
            capture_output=True, timeout=timeout,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, Exception):
        return False


def check_scanning_capabilities() -> tuple[list[dict], int, int]:
    """返回扫描能力概览列表，每项包含 name / available / suggestion.

    Returns:
        (results, available_count, total_count)
    """
    results = []

    # 可选增强（用子进程检测，防止导入挂起）
    optional_modules = [
        ("Bandit AST", "bandit", "pip install bandit>=1.7.0"),
        ("Tree-sitter", "tree_sitter_languages", "pip install tree_sitter==0.21.3 tree_sitter_languages==1.10.2"),
        ("YARA 规则", "yara", "pip install yara-python>=4.3.0"),
        ("二进制检测", "magic", "pip install python-magic>=0.4.27"),
        ("wasmtime 安装状态（不验证隔离）", "wasmtime", "pip install wasmtime>=14.0"),
    ]
    for name, module, suggestion in optional_modules:
        if _can_import(module):
            results.append({"name": name, "available": True, "suggestion": None})
        else:
            results.append({"name": name, "available": False, "suggestion": suggestion})

    # CLI 工具（检测 which）
    cli_tools = [
        ("CodeQL 接口", "codeql",
         "下载 CodeQL CLI: https://github.com/github/codeql-cli-binaries/releases"),
        ("Semgrep 接口", "semgrep", "pip install semgrep"),
    ]
    for name, cmd, suggestion in cli_tools:
        if shutil.which(cmd):
            results.append({"name": name, "available": True, "suggestion": None})
        else:
            results.append({"name": name, "available": False, "suggestion": suggestion})

    # Check this optional component without importing or downloading a model.
    from importlib.util import find_spec

    model_files = (get_config().data_dir / "models" / "all-MiniLM-L6-v2").is_dir()
    results.append({
        "name": "MiniLM 本地依赖与目录（不加载模型）",
        "available": model_files and find_spec("sentence_transformers") is not None,
        "suggestion": None,
    })

    available_count = sum(1 for r in results if r["available"])
    return results, available_count, len(results)


def cmd_doctor(args: argparse.Namespace) -> int:
    """环境自检子命令."""
    import subprocess
    from tempfile import TemporaryDirectory

    try:
        cfg = get_config()
    except OSError as exc:
        print(f"❌ 数据目录: {exc}")
        return 1

    from ssc.loader import load_index

    checks = []
    ok_count = 0

    # 1. Python 版本
    v = sys.version_info
    py_ok = v >= (3, 10)
    checks.append(("Python >= 3.10", py_ok, f"{v.major}.{v.minor}.{v.micro}"))
    ok_count += py_ok

    # 2. Security Gate 脚本存在
    gate_script = Path(__file__).parent / "gate" / "security_scan.py"
    sg_exists = gate_script.exists()
    checks.append(("Security Gate 内嵌引擎", sg_exists, str(gate_script)))
    ok_count += sg_exists

    # 3. Security Gate 可执行
    from ssc.scanner import EmbeddedProvider
    provider = EmbeddedProvider(timeout=10)
    sg_works = provider.is_available() if sg_exists else False
    checks.append(("Security Gate 可执行", sg_works, provider.version()[:50] if sg_works else "N/A"))
    ok_count += sg_works

    # 3b. Security Gate --json 输出可用
    sg_json_ok = False
    sg_json_detail = "N/A"
    if sg_exists:
        try:
            result = subprocess.run(
                [sys.executable, "-X", "utf8", str(gate_script), "--layers", "--json"],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            parsed = json.loads(result.stdout)
            sg_json_ok = result.returncode == 0 and isinstance(parsed, list) and any(
                isinstance(layer, dict) and layer.get("name") == "regex" and layer.get("available") is True
                for layer in parsed
            )
            sg_json_detail = f"层状态: {len(parsed)} 项（未扫描）" if sg_json_ok else "无法读取层状态"
        except subprocess.TimeoutExpired:
            sg_json_detail = "timeout(30s)"
        except json.JSONDecodeError as exc:
            sg_json_detail = f"JSON解析失败: {exc}"
        except Exception as exc:
            sg_json_detail = str(exc)[:60]
    checks.append(("Security Gate --layers --json", sg_json_ok, sg_json_detail))
    ok_count += sg_json_ok

    # 4. .index.json 存在
    index_skills = []
    idx_exists = cfg.index_path.is_file()
    idx_detail = "缺少索引"
    if idx_exists:
        try:
            index_skills = load_index()
            idx_detail = f"{len(index_skills)} 个目录条目"
        except (OSError, ValueError) as exc:
            idx_exists = False
            idx_detail = str(exc)
    checks.append((".index.json", idx_exists, idx_detail))
    ok_count += idx_exists

    # 5. Skills 目录
    skills_dir_ok = cfg.skills_dir.is_dir()
    checks.append(("Skills 目录", skills_dir_ok, str(cfg.skills_dir)))
    ok_count += skills_dir_ok

    # 6. SQLite WAL 支持
    try:
        with TemporaryDirectory(dir=cfg.data_dir) as probe:
            with closing(sqlite3.connect(Path(probe) / "doctor.db")) as conn:
                wal_ok = conn.execute("PRAGMA journal_mode=WAL;").fetchone() == ("wal",)
        data_writable = True
    except (OSError, sqlite3.Error):
        wal_ok = data_writable = False
    checks.append(("SQLite WAL", wal_ok, ""))
    ok_count += wal_ok

    # 7. 数据目录可写
    checks.append(("数据目录可写", data_writable, str(cfg.data_dir)))
    ok_count += data_writable

    from ssc.local_identity import verify_identity

    card_files = sorted((cfg.data_dir / "registry").glob("*.json"))
    card_errors = []
    for card_file in card_files:
        try:
            verify_identity(cfg, card_file.stem)
        except (OSError, RuntimeError, ValueError) as exc:
            card_errors.append(f"{card_file.stem}: {exc}")
    cards_ok = not card_errors
    cards_detail = ("；".join(card_errors[:3]) if card_errors
                    else f"{len(card_files)} 张本机卡通过验证" if card_files else "无注册身份证")
    checks.append(("本机身份证", cards_ok, cards_detail))
    ok_count += cards_ok
    checks.append(("扫描执行方式", True, "本机静态读取，不运行技能；未验证沙箱隔离"))
    ok_count += 1

    # 输出
    print("🏥 SSC Doctor — 环境自检")
    print("=" * 60)
    for name, ok, detail in checks:
        emoji = "✅" if ok else "❌"
        print(f"  {emoji} {name:<25} {detail}")

    print(f"\n通过: {ok_count}/{len(checks)}")
    if ok_count < len(checks):
        print("\n⚠️  部分检查未通过，请修复后重试")

    # 扫描能力概览
    cap_results, cap_available, cap_total = check_scanning_capabilities()
    from ssc.gate.security_scan import THREAT_PATTERNS

    print(f"\n核心扫描：代码/配置正则（{len(THREAT_PATTERNS)} 条）和反混淆预处理。")
    print(f"可选组件检测: {cap_available}/{cap_total}（只检查导入或命令是否存在，不表示参与扫描）。")
    for item in cap_results:
        icon = "✅" if item["available"] else "➖"
        print(f"  {icon} {item['name']}")

    if ok_count < len(checks):
        return 1
    print("\n🎉 所有检查通过")
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    """Web 服务器子命令."""
    from ssc.web_server import start_web_server
    from ssc.web_auth import generate_token, revoke_token, revoke_all_tokens, list_tokens
    from ssc.loader import init_db

    cfg = get_config()

    # Token 管理命令
    if args.regenerate_token:
        with closing(init_db()) as conn:
            token = generate_token(conn, "manual-issue")
        print(f"🔑 新 Token: {token}")
        print("旧 Token 仍有效，除非单独吊销。")
        print(f"   在本机 SSC Dashboard 粘贴此 Token（http://{cfg.web_host}:{cfg.web_port}/）")
        return 0

    if args.revoke_token:
        with closing(init_db()) as conn:
            revoked = revoke_token(conn, args.revoke_token)
        if revoked:
            print(f"✅ Token 已吊销: {args.revoke_token[:8]}...")
        else:
            print(f"❌ Token 未找到: {args.revoke_token[:8]}...")
            return 1
        return 0

    if args.revoke_all:
        with closing(init_db()) as conn:
            count = revoke_all_tokens(conn)
        print(f"✅ 已吊销所有 Token ({count} 个)")
        return 0

    if args.list_tokens:
        with closing(init_db()) as conn:
            tokens = list_tokens(conn)
        if not tokens:
            print("📭 无 Token")
        else:
            print(f"🔑 Token 列表 ({len(tokens)} 个):")
            for t in tokens:
                print(f"   {t['token_prefix']:<15} {t['description']:<20} created={t['created_at']}")
        return 0

    # 启动服务器
    if args.port:
        object.__setattr__(cfg, 'web_port', args.port)
    start_web_server()
    return 0


def get_uncached_skills(skills, cfg, conn):
    """返回未缓存的 skill 列表（哈希不匹配或无缓存）."""
    from ssc.loader import get_cached_scan
    from ssc.utils import hash_skill_dir, is_valid_skill_name

    uncached = []
    for s in skills:
        if not is_valid_skill_name(s.name):
            continue
        full_path = cfg.skills_dir / s.skill_dir
        current_hash = hash_skill_dir(full_path, cfg.hash_algo)
        existing = get_cached_scan(conn, s.name)
        if not (existing and existing.get('file_hash') == current_hash):
            uncached.append(s)
    return uncached


def _run_watch_cycle(cfg, conn, provider):
    """执行一次 watch 扫描周期，返回扫描结果列表."""
    from ssc.loader import load_index
    from ssc.scanner import CachedScanner

    skills = load_index()
    uncached = get_uncached_skills(skills, cfg, conn)

    if not uncached:
        return []

    scanner = CachedScanner(provider, conn)
    results = []
    for s in uncached:
        result = scanner.scan(s.name, s.path, force=False)
        results.append(result)
    return results


def cmd_whitelist(args: argparse.Namespace) -> int:
    from ssc.local_identity import cmd_whitelist as annotate

    return annotate(args)


def cmd_watch(args: argparse.Namespace) -> int:
    from ssc.watch import cmd_watch as watch

    return watch(args)


def cmd_feedback(args) -> int:
    """路由反馈子命令."""
    from ssc.loader import init_db, add_feedback
    from ssc.utils import is_valid_skill_name

    if not is_valid_skill_name(args.name):
        print(f"❌ 非法技能名: {args.name}")
        return 1

    conn = init_db()
    if not args.query:
        print('⚠️ 建议提供 --query 参数以便离线分析')
    add_feedback(conn, args.name, args.verdict, args.query, source='cli')
    print(f'✅ 反馈已记录: {args.name} → {args.verdict}')
    return 0


def cmd_maintenance(args) -> int:
    """数据维护：清理旧数据 + VACUUM."""
    from contextlib import closing

    from ssc.loader import cleanup_old_data, init_db, vacuum_db

    retention = args.retention or 90
    with closing(init_db()) as conn:
        print(f'🧹 清理 {retention} 天前的数据...')
        result = cleanup_old_data(conn, retention_days=retention)
        print(f'   归档 scan_history: {result["archived_history"]} 条')
        print(f'   归档 feedback: {result["archived_feedback"]} 条')

        if args.vacuum:
            print('🗜️ 执行 VACUUM...')
            try:
                vacuum_db(conn)
            except sqlite3.Error as exc:
                print(f'❌ VACUUM 失败: {exc}', file=sys.stderr)
                return 1
            print('   完成')

    print('✅ 维护完成')
    return 0


# ───────────────── 主解析器 ─────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssc",
        description="SSC — Skill Security Center",
    )
    sub = parser.add_subparsers(dest="command", help="子命令")

    # scan
    p_scan = sub.add_parser("scan", help="安全扫描")
    p_scan.add_argument("--skill", "-s", help="扫描指定 skill")
    p_scan.add_argument("--all", "-a", action="store_true", help="全量扫描")
    p_scan.add_argument("--force", "-f", action="store_true", help="忽略缓存强制扫描")
    p_scan.add_argument("--layers", action="store_true", help="显示扫描层可用状态")
    p_scan.add_argument("--json", action="store_true", dest="json_output", help="JSON output")

    # route
    p_route = sub.add_parser("route", help="Skill 路由")
    p_route.add_argument("query", help="用户意图")
    p_route.add_argument("--json", action="store_true", dest="json_output", help="JSON output")

    # quality
    p_quality = sub.add_parser("quality", help="质量评估")
    p_quality.add_argument("--top", "-n", type=int, default=10, help="显示数量")
    p_quality.add_argument("--json", action="store_true", dest="json_output", help="JSON output")

    p_catalog = sub.add_parser("catalog", help="登记已有本机技能目录（不安装、不运行）")
    catalog_actions = p_catalog.add_subparsers(dest="action", required=True)
    catalog_add = catalog_actions.add_parser("add", help="将目录加入索引")
    catalog_add.add_argument("name")
    catalog_add.add_argument("path", help="位于 SSC_SKILLS_DIR 内的目录或 SKILL.md")
    catalog_add.add_argument("--category", default="uncategorized")
    catalog_add.add_argument("--description", default="")
    catalog_add.add_argument("--tag", action="append", default=[])
    catalog_list = catalog_actions.add_parser("list", help="列出索引")
    catalog_list.add_argument("--json", action="store_true", dest="json_output")

    p_identity = sub.add_parser("identity", help="本机人工复核签发")
    identity_actions = p_identity.add_subparsers(dest="action", required=True)
    identity_issue = identity_actions.add_parser("issue", help="签发已复核的本机内容快照")
    identity_issue.add_argument("name")
    identity_issue.add_argument("--reviewed", action="store_true", help="确认已人工复核")
    identity_issue.add_argument("--replace", action="store_true", help="明确替换已受信的旧本机卡")

    # verify
    p_verify = sub.add_parser("verify", help="身份证验证")
    p_verify.add_argument("name", help="Skill 名称")

    # status
    p_status = sub.add_parser("status", help="索引、历史和最近增量检查状态")
    p_status.add_argument("--json", action="store_true", dest="json_output")

    # doctor
    sub.add_parser("doctor", help="环境自检")

    # web
    p_web = sub.add_parser("web", help="启动 Web 仪表盘")
    p_web.add_argument("--port", "-p", type=int, help="端口号")
    tokens = p_web.add_mutually_exclusive_group()
    tokens.add_argument("--issue-token", "--regenerate-token", dest="regenerate_token",
                        action="store_true", help="发放新的 Token（旧 Token 不会自动吊销）")
    tokens.add_argument("--revoke-token", metavar="TOKEN", help="吊销指定 Token")
    tokens.add_argument("--revoke-all", action="store_true", help="吊销所有 Token")
    tokens.add_argument("--list-tokens", action="store_true", help="列出所有 Token（仅显示前缀）")

    # feedback
    p_feedback = sub.add_parser('feedback', help='路由反馈')
    p_feedback.add_argument('name', help='Skill 名称')
    p_feedback.add_argument('verdict', choices=['relevant', 'irrelevant'], help='判定')
    p_feedback.add_argument('--query', '-q', default='', help='原始查询')

    # watch
    p_watch = sub.add_parser('watch', help='守护进程增量扫描')
    p_watch.add_argument('--interval', '-i', type=int, default=30, help='扫描间隔（分钟，默认30）')
    p_watch.add_argument("--once", action="store_true", help="执行一次增量检查后退出")
    p_watch.add_argument("--json", action="store_true", dest="json_output", help="一次检查的 JSON 状态")

    # maintenance
    p_maint = sub.add_parser('maintenance', help='数据维护')
    p_maint.add_argument('--retention', '-r', type=int, default=90, help='保留天数（默认90）')
    p_maint.add_argument('--vacuum', '-v', action='store_true', help='执行 VACUUM')

    # whitelist
    p_whitelist = sub.add_parser('whitelist', help='管理签名复核备注（不抑制扫描）')
    p_whitelist.add_argument('action', choices=['add', 'remove', 'list'], help='操作')
    p_whitelist.add_argument('name', help='Skill 名称')
    p_whitelist.add_argument('--rule', '-r', help='规则 ID（add/remove 时必填）')

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI 入口."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "catalog":
        from ssc.catalog import cmd_catalog

        return cmd_catalog(args)
    if args.command == "identity":
        from ssc.local_identity import cmd_identity

        return cmd_identity(args)

    commands = {
        "scan": cmd_scan,
        "route": cmd_route,
        "quality": cmd_quality,
        "verify": cmd_verify,
        "status": cmd_status,
        "doctor": cmd_doctor,
        "web": cmd_web,
        "feedback": cmd_feedback,
        "watch": cmd_watch,
        "maintenance": cmd_maintenance,
        "whitelist": cmd_whitelist,
    }

    handler = commands.get(args.command)
    if handler:
        return handler(args)

    parser.print_help()
    return 1
