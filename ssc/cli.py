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
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

# Windows GBK 编码兼容：强制 stdout 使用 UTF-8
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from ssc.config import get_config, reset_config
from ssc.utils import get_logger


def cmd_scan(args: argparse.Namespace) -> int:
    """扫描子命令."""
    from ssc.loader import load_index, init_db, get_scan_history
    from ssc.scanner import EmbeddedProvider, CachedScanner
    from ssc.job_manager import JobManager
    from ssc.models import ScanJob

    cfg = get_config()
    logger = get_logger("cli.scan")

    # --layers: query gate for layer availability and exit
    if getattr(args, "layers", False) and not args.skill and not args.all:
        return _cmd_layers(args)

    provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)

    if not provider.is_available():
        logger.error(f"Security Gate 不可用: 内嵌引擎加载失败")
        return 1

    conn = init_db()
    skills = load_index()

    if args.skill:
        # 单个 skill 扫描
        from ssc.loader import find_skill_by_name
        skill = find_skill_by_name(skills, args.skill)
        if not skill:
            logger.error(f"Skill 不存在: {args.skill}")
            return 1

        scanner = CachedScanner(provider, conn)
        result = scanner.scan(skill.name, skill.path, force=args.force)
        if getattr(args, "json_output", False):
            import json as _json
            out = {"skill": result.name, "status": result.status.value,
                   "critical": result.critical, "high": result.high,
                   "medium": result.medium, "low": result.low,
                   "total_issues": result.total_issues}
            print(_json.dumps(out, ensure_ascii=False))
        else:
            _print_scan_result(result)
        return 0 if result.status.value == "passed" else 1

    elif args.all:
        # 全量扫描（含技能名校验）
        from ssc.utils import is_valid_skill_name

        valid_skills = []
        skipped_names: list[str] = []
        for s in skills:
            if is_valid_skill_name(s.name):
                valid_skills.append(s)
            else:
                skipped_names.append(s.name)
                logger.warning(f"跳过非法技能名: {s.name}")

        jm = JobManager()
        jobs = [ScanJob(skill_name=s.name, skill_path=s.path) for s in valid_skills]

        def executor(job: ScanJob) -> Any:
            scanner = CachedScanner(provider, conn)
            return scanner.scan(job.skill_name, job.skill_path, force=args.force)

        def progress(current: int, total: int, result: Any) -> None:
            pct = current / total * 100
            status = result.result.status.value if result.result else result.state.value
            logger.info(f"[{current}/{total}] {pct:.0f}% {result.skill_name}: {status}")

        results = jm.run_batch(jobs, executor, on_progress=progress)

        # 统计
        completed = sum(1 for r in results if r.state.value == "completed")
        failed = sum(1 for r in results if r.state.value == "failed")
        passed = sum(
            1 for r in results
            if r.result is not None and r.result.status.value == "passed"
        )
        print(f"\n📊 扫描完成: {len(results)} 个 skill")
        print(f"   ✅ 通过: {passed}")
        print(f"   ❌ 失败: {completed - passed}")
        print(f"   ⚠️  错误: {failed}")
        if skipped_names:
            print(f"   🚫 跳过(非法名): {len(skipped_names)}")
            for n in skipped_names[:5]:
                print(f"      └─ {n}")
            if len(skipped_names) > 5:
                print(f"      └─ ...及 {len(skipped_names) - 5} 个其他")

        # 显示高危
        critical = [
            r for r in results
            if r.result is not None and (r.result.critical > 0 or r.result.high > 0)
        ]
        if critical:
            print(f"\n🚨 高危 Skill ({len(critical)}):")
            for r in critical[:10]:
                print(f"   {r.skill_name}: C={r.result.critical} H={r.result.high}")

        return 0
    else:
        logger.error("请指定 --skill NAME 或 --all")
        return 1


def _print_scan_result(result: Any) -> None:
    """打印单个扫描结果."""
    status_emoji = {
        "passed": "✅",
        "failed": "❌",
        "error": "⚠️",
        "timeout": "⏰",
    }
    emoji = status_emoji.get(result.status.value, "❓")
    print(f"{emoji} {result.name}: {result.status.value}")
    if result.total_issues > 0:
        print(f"   C={result.critical} H={result.high} M={result.medium} L={result.low}")
    if result.findings:
        for f in result.findings[:5]:
            print(f"   └─ [{f.severity}] {f.message[:80]}")
    _print_layer_status(result.layers_used)


def _cmd_layers(args: argparse.Namespace) -> int:
    """Query gate for scanning layer availability."""
    import subprocess as _sp
    from ssc.scanner import EmbeddedProvider
    cfg = get_config()
    provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)
    gate_script = Path(__file__).parent / "gate" / "security_scan.py"
    try:
        cmd_args = [sys.executable, str(gate_script), "--layers"]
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
    elif results and results[0].name == "(no match)":
        print("⚠️  无匹配 skill，走默认流程")
        if results[0].reasons:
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

    print("📊 Skill 质量评估报告")
    print("=" * 60)
    print(f"总计: {len(evaluated)} 个 skill")
    print()

    print("📈 等级分布:")
    for g in ["A", "B", "C", "D"]:
        count = dist.get(g, 0)
        bar = "█" * (count // 3)
        print(f"  {g}: {count:4d} {bar}")

    top_n = args.top or 10
    print(f"\n📉 Bottom {top_n} (最需改进):")
    for e in sorted(evaluated, key=lambda x: x["total"])[:top_n]:
        print(
            f"  {e['name']:<40} "
            f"score={e['total']:>2}/15 grade={e['grade']} use={e['use_count']}"
        )
        for issue in e["issues"][:2]:
            print(f"    └─ {issue}")

    if getattr(args, "json_output", False):
        import json as _json
        print(_json.dumps({"total": len(evaluated), "distribution": dist,
                            "bottom": [{"name": e["name"], "score": e["total"],
                                         "grade": e["grade"], "use_count": e["use_count"],
                                         "issues": e["issues"][:3]}
                                        for e in sorted(evaluated, key=lambda x: x["total"])[:top_n]]},
                           ensure_ascii=False))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """身份证验证子命令."""
    from ssc.loader import load_index, find_skill_by_name
    from ssc.utils import hash_skill_dir, is_valid_skill_name
    from ssc.scanner import EmbeddedProvider

    if not is_valid_skill_name(args.name):
        print(f"❌ 非法技能名: {args.name}")
        return 1

    cfg = get_config()
    skills = load_index()

    skill = find_skill_by_name(skills, args.name)
    if not skill:
        print(f"❌ Skill 不存在: {args.name}")
        return 1

    skill_dir = cfg.skills_dir / skill.skill_dir
    current_hash = hash_skill_dir(skill_dir, cfg.hash_algo)

    # 查找身份证
    from ssc.gate.shared_config import REGISTRY_DIR
    registry_dir = REGISTRY_DIR
    id_file = registry_dir / f"{args.name}.json"
    if not id_file.exists():
        print(f"⚠️  无身份证: {args.name}")
        print(f"   当前目录哈希: {current_hash[:16]}...")
        return 0

    id_card = json.loads(id_file.read_text("utf-8"))
    stored_hash = id_card.get("hash", "")

    if current_hash == stored_hash:
        print(f"✅ {args.name}: 哈希一致")
    else:
        print(f"❌ {args.name}: 哈希不一致")
        print(f"   身份证: {stored_hash[:16]}...")
        print(f"   当前:   {current_hash[:16]}...")

    # 验证签名（P0-1）
    from ssc.gate.identity_signer import IdentitySigner
    signer = IdentitySigner()
    sig_valid, sig_reason = signer.verify_card(id_card)
    if sig_valid:
        print(f"✅ 签名有效: {sig_reason}")
    else:
        print(f"🔴 签名无效: {sig_reason}")
        print(f"   ⚠️  身份证可能已被篡改！")

    # 显示威胁信息
    threats = id_card.get("threats", [])
    if threats:
        print(f"   威胁: {len(threats)} 条")
        for t in threats[:3]:
            print(f"     └─ {t}")

    return 0


def cmd_status(args: argparse.Namespace) -> int:
    """系统状态子命令."""
    from ssc.loader import load_index, init_db
    from ssc.scanner import EmbeddedProvider

    cfg = get_config()
    skills = load_index()
    provider = EmbeddedProvider(timeout=30)

    print("🎀 SSC 系统状态")
    print("=" * 60)
    print(f"Skills: {len(skills)}")
    print(f"使用中: {sum(1 for s in skills if s.use_count > 0)}")
    print(f"数据库: {cfg.db_path} ({'存在' if cfg.db_path.exists() else '不存在'})")
    print(f"索引:   {cfg.index_path} ({'存在' if cfg.index_path.exists() else '不存在'})")
    print(f"Security Gate: {'✅ 可用' if provider.is_available() else '❌ 不可用'}")
    print(f"版本: {provider.version()[:50]}")

    # DB 统计
    if cfg.db_path.exists():
        conn = init_db()
        cache_count = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0]
        history_count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        print(f"扫描缓存: {cache_count} 条")
        print(f"扫描历史: {history_count} 条")

        # 反馈统计
        from ssc.router import get_feedback_stats
        fb = get_feedback_stats(conn)
        if fb["total"] > 0:
            print(f"\n📊 反馈统计 (近30天)")
            print(f"   总反馈: {fb['total']} (relevant={fb['relevant']}, irrelevant={fb['irrelevant']})")
            if fb["top_relevant"]:
                print(f"   Top Relevant: {', '.join(f'{n}({c})' for n, c in fb['top_relevant'][:3])}")
            if fb["controversial"]:
                print(f"   高争议: {', '.join(f'{n}({r}/{i})' for n, r, i in fb['controversial'][:3])}")

    return 0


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
        (results, core_count, total_count)
    """
    results = []

    # 核心能力（始终可用）
    core_modules = [
        "正则威胁模式 (42条)",
        "反混淆引擎",
        "审计钩子",
        "供应链检测",
        "身份证签名",
    ]
    for name in core_modules:
        results.append({"name": name, "available": True, "suggestion": None})

    # 可选增强（用子进程检测，防止导入挂起）
    optional_modules = [
        ("Bandit AST", "bandit", "pip install bandit>=1.7.0"),
        ("Tree-sitter", "tree_sitter_languages", "pip install tree_sitter_languages>=2023.7"),
        ("YARA 规则", "yara", "pip install yara-python>=4.3.0"),
        ("二进制检测", "magic", "pip install python-magic>=0.4.27"),
        ("WASM 沙箱", "wasmtime", "pip install wasmtime>=14.0"),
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

    # CodeT5（检测 torch，超时 15 秒）
    if _can_import("torch", timeout=15):
        results.append({"name": "CodeT5 语义分析", "available": True, "suggestion": None})
    else:
        results.append({
            "name": "CodeT5 语义分析",
            "available": False,
            "suggestion": "pip install torch>=2.0 transformers>=4.30（约 500MB）",
        })

    core_count = sum(1 for r in results[:len(core_modules)] if r["available"])
    available_count = sum(1 for r in results if r["available"])
    return results, available_count, len(results)


def cmd_doctor(args: argparse.Namespace) -> int:
    """环境自检子命令."""
    import subprocess

    cfg = get_config()
    checks = []
    ok_count = 0

    # 1. Python 版本
    v = sys.version_info
    py_ok = v >= (3, 10)
    checks.append(("Python >= 3.10", py_ok, f"{v.major}.{v.minor}.{v.micro}"))
    ok_count += py_ok

    # 2. Security Gate 脚本存在
    from pathlib import Path as _Path
    gate_script = _Path(__file__).parent / "gate" / "security_scan.py"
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
                [sys.executable, str(gate_script), "--audit-all", "--json"],
                capture_output=True, text=True, timeout=60,
            )
            parsed = json.loads(result.stdout)
            sg_json_ok = isinstance(parsed, dict)
            sg_json_detail = f"keys={list(parsed.keys())}" if sg_json_ok else "非dict"
        except subprocess.TimeoutExpired:
            sg_json_detail = "timeout(60s)"
        except json.JSONDecodeError as exc:
            sg_json_detail = f"JSON解析失败: {exc}"
        except Exception as exc:
            sg_json_detail = str(exc)[:60]
    checks.append(("Security Gate --json", sg_json_ok, sg_json_detail))
    ok_count += sg_json_ok

    # 4. .index.json 存在
    idx_exists = cfg.index_path.exists()
    idx_size = cfg.index_path.stat().st_size / 1024 if idx_exists else 0
    checks.append((".index.json", idx_exists, f"{idx_size:.1f}KB"))
    ok_count += idx_exists

    # 5. Skills 目录
    skills_dir_ok = cfg.skills_dir.is_dir()
    checks.append(("Skills 目录", skills_dir_ok, str(cfg.skills_dir)))
    ok_count += skills_dir_ok

    # 6. SQLite WAL 支持
    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("PRAGMA journal_mode=WAL;")
        wal_ok = True
        conn.close()
    except Exception:
        wal_ok = False
    checks.append(("SQLite WAL", wal_ok, ""))
    ok_count += wal_ok

    # 7. 数据目录可写
    cfg.ensure_dirs()
    data_writable = cfg.data_dir.is_dir()
    checks.append(("数据目录可写", data_writable, str(cfg.data_dir)))
    ok_count += data_writable

    # 8. 身份证新鲜度检查
    from ssc.utils import hash_skill_dir
    from ssc.gate.shared_config import REGISTRY_DIR
    registry_dir = REGISTRY_DIR
    stale_skills = []
    total_registered = 0
    if registry_dir.is_dir():
        for card_file in sorted(registry_dir.glob("*.json")):
            try:
                card = json.loads(card_file.read_text(encoding="utf-8"))
                skill_name = card.get("name", "")
                stored_hash = card.get("hash", "")
                if not skill_name or not stored_hash:
                    continue
                total_registered += 1
                # 递归查找技能目录（可能在子目录中）
                skill_dir = None
                for candidate in cfg.skills_dir.rglob(skill_name):
                    if candidate.is_dir() and (candidate / "SKILL.md").exists():
                        skill_dir = candidate
                        break
                if skill_dir is None:
                    stale_skills.append(f"{skill_name} (目录不存在)")
                    continue
                current_hash = hash_skill_dir(skill_dir)
                if current_hash != stored_hash:
                    stale_skills.append(skill_name)
            except Exception:
                continue
    id_fresh = len(stale_skills) == 0
    if total_registered == 0:
        id_detail = "无注册身份证"
    elif id_fresh:
        id_detail = f"{total_registered}/{total_registered} 一致"
    else:
        id_detail = f"{len(stale_skills)} 个过期: {', '.join(stale_skills[:5])}"
    checks.append(("身份证新鲜度", id_fresh, id_detail))
    ok_count += id_fresh

    # 9. 身份证签名验证（P0-1）
    from ssc.gate.identity_signer import IdentitySigner
    signer = IdentitySigner()
    invalid_signatures = []
    total_signed = 0
    if registry_dir.is_dir():
        for card_file in sorted(registry_dir.glob("*.json")):
            try:
                card = json.loads(card_file.read_text(encoding="utf-8"))
                if "signature" not in card:
                    continue
                total_signed += 1
                is_valid, reason = signer.verify_card(card)
                if not is_valid:
                    invalid_signatures.append(card.get("name", card_file.stem))
            except Exception:
                continue
    sig_ok = len(invalid_signatures) == 0
    if total_signed == 0:
        sig_detail = "无签名身份证"
    elif sig_ok:
        sig_detail = f"{total_signed}/{total_signed} 签名有效"
    else:
        sig_detail = f"🔴 {len(invalid_signatures)} 个签名无效: {', '.join(invalid_signatures[:5])}"
    checks.append(("身份证签名", sig_ok, sig_detail))
    ok_count += sig_ok

    # 10. 沙箱状态检查（P1-1）
    from ssc.gate.sandbox import get_sandbox_status
    sandbox_info = get_sandbox_status()
    sandbox_mode = sandbox_info.get("mode", "unknown")
    sandbox_desc = sandbox_info.get("description", "")
    sandbox_limitations = sandbox_info.get("limitations", [])
    sandbox_ok = sandbox_mode in ("wasmtime", "process")
    if sandbox_ok:
        sandbox_detail = f"{sandbox_mode} — {sandbox_desc}"
        if sandbox_limitations:
            sandbox_detail += f" (限制: {', '.join(sandbox_limitations)})"
    else:
        sandbox_detail = f"🔴 沙箱不可用: {sandbox_info.get('error', '未知错误')}"
    checks.append(("沙箱执行环境", sandbox_ok, sandbox_detail))
    ok_count += sandbox_ok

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
    core_names = {"正则威胁模式 (42条)", "反混淆引擎", "审计钩子", "供应链检测", "身份证签名"}

    print(f"\n{'=' * 60}")
    print("📊 扫描能力概览")
    print("=" * 60)

    print("\n核心能力（始终可用）:")
    for r in cap_results:
        if r["name"] in core_names:
            print(f"  ✅ {r['name']}")

    print("\n可选增强:")
    for r in cap_results:
        if r["name"] not in core_names:
            if r["available"]:
                print(f"  ✅ {r['name']}")
            else:
                icon = "⚠️" if "500MB" in (r["suggestion"] or "") else "❌"
                print(f"  {icon} {r['name']} → 安装命令: {r['suggestion']}")

    # 判断模式
    core_only = cap_available <= 5
    if core_only:
        mode = f"轻量模式（{cap_available}/{cap_total} 层可用）"
    elif cap_available >= cap_total - 2:
        mode = f"完整模式（{cap_available}/{cap_total} 层可用）"
    else:
        mode = f"部分增强（{cap_available}/{cap_total} 层可用）"
    print(f"\n当前: {mode}")
    print("完整安装: pip install -r requirements-full.txt")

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
        conn = init_db()
        token = generate_token(conn, "manual-regenerate")
        print(f"🔑 新 Token: {token}")
        print(f"   URL: http://{cfg.web_host}:{cfg.web_port}/?token={token}")
        return 0

    if args.revoke_token:
        conn = init_db()
        if revoke_token(conn, args.revoke_token):
            print(f"✅ Token 已吊销: {args.revoke_token[:8]}...")
        else:
            print(f"❌ Token 未找到: {args.revoke_token[:8]}...")
            return 1
        return 0

    if args.revoke_all:
        conn = init_db()
        count = revoke_all_tokens(conn)
        print(f"✅ 已吊销所有 Token ({count} 个)")
        return 0

    if args.list_tokens:
        conn = init_db()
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


def cmd_whitelist(args) -> int:
    """白名单管理子命令."""
    from ssc.gate.identity_signer import IdentitySigner

    signer = IdentitySigner()
    action = args.action
    skill_name = args.name

    if action == "list":
        # 列出白名单规则
        rules = signer.get_whitelist(skill_name)
        if not rules:
            print(f"📭 {skill_name} 无白名单规则")
        else:
            print(f"📋 {skill_name} 白名单规则 ({len(rules)} 个):")
            for rule in rules:
                print(f"  - {rule}")
        return 0

    if action == "add":
        if not args.rule:
            print("❌ add 操作需要 --rule 参数")
            return 1
        try:
            signer.add_whitelist_rule(skill_name, args.rule)
            print(f"✅ 已添加白名单规则: {skill_name} -> {args.rule}")
            return 0
        except FileNotFoundError as e:
            print(f"❌ {e}")
            return 1

    if action == "remove":
        if not args.rule:
            print("❌ remove 操作需要 --rule 参数")
            return 1
        try:
            signer.remove_whitelist_rule(skill_name, args.rule)
            print(f"✅ 已移除白名单规则: {skill_name} -> {args.rule}")
            return 0
        except FileNotFoundError as e:
            print(f"❌ {e}")
            return 1

    print(f"❌ 未知操作: {action}")
    return 1


def cmd_watch(args) -> int:
    """守护进程模式：每 30 分钟增量扫描未缓存 skill，检测新威胁."""
    import time as _time
    from ssc.loader import init_db
    from ssc.scanner import EmbeddedProvider
    from ssc.alerts import send_threat_alert, send_health_summary

    cfg = get_config()
    interval = args.interval * 60  # 分钟转秒
    conn = init_db()
    provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)
    logger = get_logger('watch')

    # 初始化通知配置
    # Alert system is always available (in-process, no config needed)

    if not provider.is_available():
        logger.error('Security Gate 不可用: 内嵌引擎加载失败')
        return 1

    consecutive_clean = 0
    _silence_until: dict[str, float] = {}  # key=f'{skill_name}:{rule_id}' → silence_until_timestamp
    SILENCE_SECONDS = 6 * 3600  # 6小时
    logger.info(f'SSC Watch 启动: 间隔 {args.interval} 分钟')
    print(f'👁️ SSC Watch 启动: 每 {args.interval} 分钟增量扫描，Ctrl+C 停止')

    try:
        while True:
            results = _run_watch_cycle(cfg, conn, provider)

            if not results:
                consecutive_clean += 1
                if consecutive_clean >= 3:
                    silenced = sum(1 for t in _silence_until.values() if _time.time() < t)
                    suffix = f'（静默中威胁: {silenced} 个）' if silenced > 0 else ''
                    print(f'✅ [{_time.strftime("%H:%M")}] 环境健康: 连续 {consecutive_clean} 次无新威胁{suffix}')
                    consecutive_clean = 0
                else:
                    print(f'[{_time.strftime("%H:%M")}] 全部已缓存，跳过')
            else:
                print(f'[{_time.strftime("%H:%M")}] 扫描完成 {len(results)} 个 skill')
                new_threats = [r for r in results if r.critical > 0 or r.high > 0]
                if new_threats:
                    consecutive_clean = 0
                    for r in new_threats:
                        if r.findings:
                            for finding in r.findings:
                                key = f'{r.name}:{finding.rule_id}'
                                if key in _silence_until and _time.time() < _silence_until[key]:
                                    logger.debug(f'告警已静默: {key}')
                                else:
                                    msg = f'🚨 [{_time.strftime("%H:%M")}] 新威胁: {r.name} [{finding.rule_id}] {finding.message[:80]}'
                                    print(msg)
                                    logger.warning(msg)
                                    _silence_until[key] = _time.time() + SILENCE_SECONDS
                                    # 发送通知
                                    send_threat_alert(r.name, finding.severity if hasattr(finding, 'severity') else 'high', 1, finding.message[:200])
                        else:
                            msg = f'🚨 [{_time.strftime("%H:%M")}] 新威胁: {r.name} C={r.critical} H={r.high}'
                            print(msg)
                            logger.warning(msg)
                            # 发送通知
                            send_threat_alert(r.name, 'critical' if r.critical > 0 else 'high', r.critical + r.high)
                else:
                    consecutive_clean += 1
                    if consecutive_clean >= 3:
                        silenced = sum(1 for t in _silence_until.values() if _time.time() < t)
                        suffix = f'（静默中威胁: {silenced} 个）' if silenced > 0 else ''
                        print(f'✅ [{_time.strftime("%H:%M")}] 环境健康: 连续 {consecutive_clean} 次无新威胁{suffix}')
                        consecutive_clean = 0
                        # 发送健康摘要
                        send_health_summary( len(results), 0, silenced, f'连续 {consecutive_clean} 次无新威胁')

            _time.sleep(interval)
    except KeyboardInterrupt:
        print('\n🛑 SSC Watch 停止')
        return 0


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

    # verify
    p_verify = sub.add_parser("verify", help="身份证验证")
    p_verify.add_argument("name", help="Skill 名称")

    # status
    sub.add_parser("status", help="系统状态")

    # doctor
    sub.add_parser("doctor", help="环境自检")

    # web
    p_web = sub.add_parser("web", help="启动 Web 仪表盘")
    p_web.add_argument("--port", "-p", type=int, help="端口号")
    p_web.add_argument("--regenerate-token", action="store_true", help="重新生成 Token")
    p_web.add_argument("--revoke-token", metavar="TOKEN", help="吊销指定 Token")
    p_web.add_argument("--revoke-all", action="store_true", help="吊销所有 Token")
    p_web.add_argument("--list-tokens", action="store_true", help="列出所有 Token")

    # feedback
    p_feedback = sub.add_parser('feedback', help='路由反馈')
    p_feedback.add_argument('name', help='Skill 名称')
    p_feedback.add_argument('verdict', choices=['relevant', 'irrelevant'], help='判定')
    p_feedback.add_argument('--query', '-q', default='', help='原始查询')

    # watch
    p_watch = sub.add_parser('watch', help='守护进程增量扫描')
    p_watch.add_argument('--interval', '-i', type=int, default=30, help='扫描间隔（分钟，默认30）')
    # Notifications via Web UI alert center (no config needed)

    # maintenance
    p_maint = sub.add_parser('maintenance', help='数据维护')
    p_maint.add_argument('--retention', '-r', type=int, default=90, help='保留天数（默认90）')
    p_maint.add_argument('--vacuum', '-v', action='store_true', help='执行 VACUUM')

    # whitelist
    p_whitelist = sub.add_parser('whitelist', help='白名单管理')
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
