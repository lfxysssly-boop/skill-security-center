#!/usr/bin/env python3
"""
Code Pattern Recognizer — AST 功能模式模板匹配
用 ast.NodeVisitor 识别 10+ 种常见代码功能模式。

用法:
  python3 code_patterns.py <skill目录>    # 识别功能模式并输出 JSON
"""

import ast
import json
import re
import sys
from pathlib import Path
from typing import Optional
# Ensure sibling modules are importable (standalone + package mode)
_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)




try:
    from .shared_config import CODE_EXTS, SKIP_DIRS, SKIP_FILES
except ImportError:
    from shared_config import CODE_EXTS, SKIP_DIRS, SKIP_FILES

# ─── 功能模式定义 ────────────────────────────────────────────────
# 每种模式: (pattern_id, display_name, detector_function_name)

PATTERN_REGISTRY = [
    ("file_readwrite", "文件读写"),
    ("http_request", "HTTP 请求"),
    ("json_csv_process", "JSON/CSV 处理"),
    ("regex_search", "正则搜索"),
    ("database_connect", "数据库连接"),
    ("subprocess_call", "子进程调用"),
    ("async_io", "异步 I/O"),
    ("file_path_manipulation", "文件路径操作"),
    ("logging_output", "日志/输出"),
    ("crypto_hash", "加密/哈希"),
]


class PatternVisitor(ast.NodeVisitor):
    """AST 访问器，识别各种功能模式"""

    def __init__(self):
        self.patterns = {
            "file_readwrite": [],
            "http_request": [],
            "json_csv_process": [],
            "regex_search": [],
            "database_connect": [],
            "subprocess_call": [],
            "async_io": [],
            "file_path_manipulation": [],
            "logging_output": [],
            "crypto_hash": [],
        }

    def visit_Call(self, node):
        """检测函数调用"""
        call_name = self._get_call_name(node)

        # 文件读写
        if call_name in ("open", "Path.open", "read_text", "write_text",
                         "read_bytes", "write_bytes", "readlines", "writelines"):
            self._add("file_readwrite", node, f"{call_name}()")

        # HTTP 请求
        if call_name in ("requests.get", "requests.post", "requests.put",
                         "requests.delete", "requests.patch",
                         "urllib.request.urlopen", "httpx.get", "httpx.post",
                         "aiohttp.get", "aiohttp.post"):
            self._add("http_request", node, f"{call_name}()")

        # JSON/CSV 处理
        if call_name in ("json.loads", "json.dumps", "json.load", "json.dump",
                         "csv.reader", "csv.writer", "csv.DictReader", "csv.DictWriter",
                         "pandas.read_csv", "pandas.read_json"):
            self._add("json_csv_process", node, f"{call_name}()")

        # 正则搜索
        if call_name in ("re.search", "re.match", "re.findall", "re.sub",
                         "re.compile", "re.split"):
            self._add("regex_search", node, f"{call_name}()")

        # 数据库连接
        if call_name in ("sqlite3.connect", "psycopg2.connect", "pymysql.connect",
                         "mysql.connector.connect", "asyncpg.connect",
                         "motor.motor_asyncio.AsyncIOMotorClient"):
            self._add("database_connect", node, f"{call_name}()")

        # 子进程调用
        if call_name in ("subprocess.run", "subprocess.call", "subprocess.Popen",
                         "subprocess.check_call", "subprocess.check_output",
                         "os.system", "os.popen", "commands.getoutput"):
            self._add("subprocess_call", node, f"{call_name}()")

        # 加密/哈希
        if call_name in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256",
                         "hashlib.sha512", "hmac.new", "cryptography.fernet.Fernet",
                         "hashlib.pbkdf2_hmac"):
            self._add("crypto_hash", node, f"{call_name}()")

        # 日志/输出
        if call_name in ("print", "logging.info", "logging.warning",
                         "logging.error", "logging.debug", "sys.stdout.write",
                         "logger.info", "logger.error"):
            self._add("logging_output", node, f"{call_name}()")

        # 文件路径操作
        if call_name in ("os.path.join", "os.path.exists", "os.path.isdir",
                         "os.path.isfile", "os.listdir", "os.makedirs",
                         "os.mkdir", "shutil.copy", "shutil.move",
                         "pathlib.Path.glob", "pathlib.Path.mkdir",
                         "glob.glob", "fnmatch.fnmatch"):
            self._add("file_path_manipulation", node, f"{call_name}()")

        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node):
        """检测异步函数定义"""
        self._add("async_io", node, f"async def {node.name}()")
        self.generic_visit(node)

    def visit_Await(self, node):
        """检测 await 表达式"""
        self._add("async_io", node, "await 表达式")
        self.generic_visit(node)

    def _get_call_name(self, node) -> str:
        """提取函数调用的完整名称"""
        func = node.func
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Attribute):
                # 递归展开链式调用 a.b.c → 手动构建
                parts = []
                cur = func.value
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    parts.append(cur.id)
                parts.reverse()
                parts.append(func.attr)
                return ".".join(parts)
            elif isinstance(func.value, ast.Name):
                return f"{func.value.id}.{func.attr}"
        elif isinstance(func, ast.Name):
            return func.id
        return ""

    def _add(self, pattern_id: str, node, description: str):
        """记录一个模式匹配"""
        line = getattr(node, "lineno", 0)
        self.patterns[pattern_id].append({
            "line": line,
            "description": description,
        })


def recognize_patterns(skill_dir: Path) -> dict:
    """识别 skill 目录中所有 Python 文件的功能模式"""

    all_patterns = {pid: [] for pid, _ in PATTERN_REGISTRY}
    files_analyzed = 0

    for filepath in sorted(skill_dir.rglob("*.py")):
        if any(part in SKIP_DIRS for part in filepath.parts):
            continue
        if filepath.name in SKIP_FILES:
            continue

        files_analyzed += 1
        try:
            content = filepath.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(content, filename=str(filepath))
            visitor = PatternVisitor()
            visitor.visit(tree)

            rel_path = str(filepath.relative_to(skill_dir))
            for pid, matches in visitor.patterns.items():
                for m in matches:
                    m["file"] = rel_path
                    all_patterns[pid].append(m)
        except (SyntaxError, ValueError):
            pass

    # 构建摘要
    summary = {}
    for pid, display_name in PATTERN_REGISTRY:
        count = len(all_patterns[pid])
        summary[pid] = {"name": display_name, "count": count}

    return {
        "files_analyzed": files_analyzed,
        "patterns": all_patterns,
        "summary": summary,
        "total_matches": sum(len(v) for v in all_patterns.values()),
    }


def format_pattern_report(result: dict, skill_name: str = "") -> str:
    lines = [f"🧩 代码模式识别: {skill_name}", "━" * 40, f"📄 分析文件: {result['files_analyzed']} 个"]

    if result["total_matches"] == 0:
        lines.append("ℹ️ 未识别到功能模式")
        return "\n".join(lines)

    lines.append(f"📊 总匹配: {result['total_matches']} 处\n")

    for pid, info in result["summary"].items():
        if info["count"] == 0:
            continue
        matches = result["patterns"][pid]
        lines.append(f"• {info['name']} ({info['count']})")
        for m in matches[:3]:
            lines.append(f"  ↳ {m.get('file', '?')}:{m['line']} {m['description']}")
        if len(matches) > 3:
            lines.append(f"  ... 共 {len(matches)} 处")
        lines.append("")

    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    skill_dir = Path(sys.argv[1])
    if not skill_dir.exists(): print(f"❌ 路径不存在: {skill_dir}"); sys.exit(1)
    result = recognize_patterns(skill_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print("\n" + format_pattern_report(result, skill_dir.name))

if __name__ == "__main__":
    main()
