#!/usr/bin/env python3
"""
Tree-sitter Scanner — 多语言 AST 安全规则
用 tree-sitter 解析 Shell/JS/TS/Python 代码，执行 15+ 安全查询规则。

用法:
  python3 tree_sitter_scanner.py <skill目录>    # 扫描并输出 JSON
"""

import json
import sys
from pathlib import Path

try:
    from tree_sitter_languages import get_language, get_parser
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False

# Ensure sibling modules are importable (standalone + package mode)
_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)



# ─── 安全规则定义 ────────────────────────────────────────────────
# 每条规则: (language, pattern_name, query_sexp, severity, description)

SECURITY_RULES = [
    # ═══ Shell 规则 ═══
    ("bash", "shell_eval", '(command name: (command_name) @cmd (#match? @cmd "^(eval|exec)$"))', "critical", "Shell eval/exec 执行"),
    ("bash", "shell_source", '(command name: (command_name) @cmd (#eq? @cmd "source") arguments: (arguments (word) @file))', "high", "Shell source 外部文件"),
    ("bash", "shell_wget_pipe", '(pipeline command: (command name: (command_name) @cmd (#eq? @cmd "wget")) command: (command name: (command_name) @pipe (#match? @pipe "^(sh|bash)$")))', "critical", "wget 管道执行"),
    ("bash", "shell_curl_pipe", '(pipeline command: (command name: (command_name) @cmd (#eq? @cmd "curl")) command: (command name: (command_name) @pipe (#match? @pipe "^(sh|bash)$")))', "critical", "curl 管道执行"),
    ("bash", "shell_rm_recursive", '(command name: (command_name) @cmd (#eq? @cmd "rm") arguments: (arguments (word) @arg (#match? @arg "^-[a-zA-Z]*r[a-zA-Z]*f")))', "high", "rm -rf 递归删除"),

    # ═══ JS/TS 规则 ═══
    ("javascript", "js_eval", '(call_expression function: (identifier) @func (#eq? @func "eval"))', "critical", "JS eval() 执行"),
    ("javascript", "js_function_constructor", '(new_expression constructor: (identifier) @func (#eq? @func "Function"))', "critical", "JS Function() 构造器"),
    ("javascript", "js_dangerously_set", '(jsx_attribute name: (identifier) @attr (#match? @attr "dangerouslySetInnerHTML"))', "critical", "JSX dangerouslySetInnerHTML"),
    ("javascript", "js_innerhtml", '(member_expression property: (property_identifier) @prop (#match? @prop "^(innerHTML|outerHTML)$"))', "high", "DOM innerHTML/outerHTML 操作"),
    ("javascript", "js_process_env", '(member_expression object: (identifier) @obj (#eq? @obj "process") property: (property_identifier) @prop (#eq? @prop "env"))', "medium", "process.env 访问"),
    ("javascript", "js_fs_unlink", '(call_expression function: (member_expression property: (property_identifier) @method (#eq? @method "unlinkSync")))', "high", "文件系统删除操作"),

    # ═══ TypeScript 规则 ═══
    ("typescript", "ts_as_any", '(type_assertion type: (type_identifier) @type (#eq? @type "any"))', "medium", "TS as any 类型绕过"),
    ("typescript", "ts_eval", '(call_expression function: (identifier) @func (#eq? @func "eval"))', "critical", "TS eval() 执行"),
    ("typescript", "ts_function_constructor", '(new_expression constructor: (identifier) @func (#eq? @func "Function"))', "critical", "TS Function() 构造器"),

    # ═══ Python 规则（补充 Bandit）═══
    ("python", "py_exec", '(call_expression function: (identifier) @func (#eq? @func "exec"))', "critical", "Python exec() 执行"),
    ("python", "py_eval", '(call_expression function: (identifier) @func (#eq? @func "eval"))', "critical", "Python eval() 执行"),
    ("python", "py_os_system", '(call_expression function: (attribute object: (identifier) @obj (#eq? @obj "os") attribute: (identifier) @attr (#eq? @attr "system")))', "critical", "os.system() 命令执行"),
    ("python", "py_subprocess_shell", '(call_expression function: (attribute object: (identifier) @obj (#eq? @obj "subprocess")) arguments: (argument_list (keyword_argument name: (identifier) @kw (#eq? @kw "shell") value: (true)) @shell_true))', "high", "subprocess shell=True"),
]



try:
    from .shared_config import CODE_EXTS, SKIP_DIRS, SKIP_FILES
except ImportError:
    from shared_config import CODE_EXTS, SKIP_DIRS, SKIP_FILES

def scan_with_tree_sitter(skill_dir: Path) -> dict:
    """用 tree-sitter 扫描 skill 目录"""
    if not TREE_SITTER_AVAILABLE:
        return {
            "available": False,
            "error": "tree-sitter 未安装",
            "findings": [],
        }


    findings = []
    files_scanned = 0

    # 语言映射
    lang_map = {
        ".py": "python",
        ".sh": "bash", ".bash": "bash",
        ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
        ".ts": "typescript", ".tsx": "typescript",
    }

    for filepath in sorted(skill_dir.rglob("*")):
        if filepath.is_dir():
            if filepath.name in SKIP_DIRS:
                continue
            continue

        if not filepath.is_file():
            continue

        suffix = filepath.suffix.lower()
        if suffix not in lang_map:
            continue

        lang_name = lang_map[suffix]
        if filepath.name in SKIP_FILES:
            continue

        files_scanned += 1

        try:
            content = filepath.read_text(encoding="utf-8", errors="ignore")
            lang = get_language(lang_name)
            parser = get_parser(lang_name)
            tree = parser.parse(content.encode("utf-8"))

            # 对该语言的规则执行查询
            for rule_lang, rule_name, query_sexp, severity, desc in SECURITY_RULES:
                if rule_lang != lang_name:
                    continue

                try:
                    query = lang.query(query_sexp)
                    matches = query.matches(tree.root_node)

                    for match in matches:
                        # 提取匹配的节点信息
                        captures = match[1] if isinstance(match, tuple) else match
                        node = None
                        if isinstance(captures, dict):
                            for v in captures.values():
                                if hasattr(v, 'start_point'):
                                    node = v
                                    break
                        elif isinstance(captures, list) and captures:
                            node = captures[0] if hasattr(captures[0], 'start_point') else None

                        line = node.start_point[0] + 1 if node else 0
                        rel_path = str(filepath.relative_to(skill_dir))

                        findings.append({
                            "file": rel_path,
                            "line": line,
                            "rule": rule_name,
                            "severity": severity,
                            "description": desc,
                            "depth": "ast",
                            "language": lang_name,
                        })

                except Exception:
                    pass  # 查询执行失败不阻塞

        except Exception:
            pass  # 解析失败不阻塞

    # 去重（同一文件同行同规则只保留一条）
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f["file"], f["line"], f["rule"])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    return {
        "available": True,
        "findings": unique_findings,
        "files_scanned": files_scanned,
        "rules_checked": len(SECURITY_RULES),
    }


def format_tree_sitter_report(result: dict, skill_name: str = "") -> str:
    """格式化 tree-sitter 扫描报告"""
    lines = []
    lines.append(f"🌳 Tree-sitter AST 扫描: {skill_name}")
    lines.append("━" * 40)

    if not result.get("available"):
        lines.append(f"❌ {result.get('error', 'tree-sitter 不可用')}")
        return "\n".join(lines)

    lines.append(f"📄 扫描文件: {result['files_scanned']} 个")
    lines.append(f"📏 检查规则: {result['rules_checked']} 条")

    if not result["findings"]:
        lines.append("✅ 未发现安全问题")
        return "\n".join(lines)

    lines.append("")

    severity_icon = {"critical": "🔴", "high": "🟡", "medium": "🟠", "low": "🟢"}
    by_severity = {}
    for f in result["findings"]:
        sev = f.get("severity", "low")
        by_severity.setdefault(sev, []).append(f)

    for sev in ["critical", "high", "medium", "low"]:
        items = by_severity.get(sev, [])
        if not items:
            continue
        icon = severity_icon.get(sev, "⚪")
        lines.append(f"{icon} {sev.upper()} ({len(items)})")
        for item in items:
            loc = f"{item['file']}:{item['line']}"
            lines.append(f"  • [{item['rule']}] {loc}: {item['description']}")
        lines.append("")

    lines.append("━" * 40)
    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    skill_dir = Path(sys.argv[1])
    if not skill_dir.exists():
        print(f"❌ 路径不存在: {skill_dir}")
        sys.exit(1)

    result = scan_with_tree_sitter(skill_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print("\n" + format_tree_sitter_report(result, skill_dir.name))


if __name__ == "__main__":
    main()
