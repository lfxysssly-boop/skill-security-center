#!/usr/bin/env python3
"""
Function Extractor — 从代码文件中提取实际功能
用 Python ast 模块解析语法树，用正则解析 Shell/JS。
不执行任何代码，只做静态分析。

用法:
  python3 function_extractor.py <skill目录>    # 提取功能并输出 JSON
"""

import ast
import re
import json
import sys
from pathlib import Path
from typing import Optional

_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)

# ─── Python AST 提取 ──────────────────────────────────────────────

def parse_docstring(docstring: str) -> dict:
    """解析 Python docstring，支持 Google/NumPy/Sphinx 三种格式
    返回: {summary, args: [{name, type, desc}], returns: {type, desc}, raises: [{type, desc}]}
    """
    result = {"summary": "", "args": [], "returns": None, "raises": []}
    lines = docstring.strip().split("\n")

    if not lines:
        return result

    # 提取 Summary（第一行或第一段）
    summary_lines = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            break
        summary_lines.append(stripped)
    result["summary"] = " ".join(summary_lines)[:200]

    # 尝试检测格式并解析
    full_text = "\n".join(lines)

    # Google style: Args:, Returns:, Raises:
    if re.search(r'^\s*(Args|Arguments|Parameters|Returns?|Raises?|Exceptions?):\s*$', full_text, re.MULTILINE):
        _parse_google_style(full_text, result)
    # NumPy style: Parameters\n----------  / Returns\n-------
    elif re.search(r'^\s*(Parameters|Returns|Raises|Exceptions)\s*\n\s*-+', full_text, re.MULTILINE):
        _parse_numpy_style(full_text, result)
    # Sphinx style: :param name:, :returns:, :raises Exc:
    elif re.search(r'^\s*:param\s+', full_text, re.MULTILINE):
        _parse_sphinx_style(full_text, result)

    return result


def _parse_google_style(text: str, result: dict):
    """解析 Google style docstring"""
    sections = re.split(r'^\s*(Args|Arguments|Parameters|Returns?|Raises?|Exceptions?):\s*$',
                        text, flags=re.MULTILINE)

    i = 1
    while i < len(sections) - 1:
        section_name = sections[i].lower()
        section_body = sections[i + 1]
        i += 2

        if section_name in ("args", "arguments", "parameters"):
            for line in section_body.strip().split("\n"):
                m = re.match(r'\s+(\w+)\s*(?:\(([^)]+)\))?\s*:\s*(.+)', line)
                if m:
                    result["args"].append({
                        "name": m.group(1),
                        "type": m.group(2) or "",
                        "desc": m.group(3).strip()[:100],
                    })
        elif section_name in ("return", "returns"):
            body = section_body.strip()
            if body:
                m = re.match(r'\s*(?:\(([^)]+)\))?\s*:?\s*(.+)', body.split("\n")[0])
                if m:
                    result["returns"] = {
                        "type": m.group(1) or "",
                        "desc": (m.group(2) or "").strip()[:100],
                    }
        elif section_name in ("raise", "raises", "exception", "exceptions"):
            for line in section_body.strip().split("\n"):
                m = re.match(r'\s+(\w+)\s*:\s*(.+)', line)
                if m:
                    result["raises"].append({
                        "type": m.group(1),
                        "desc": m.group(2).strip()[:100],
                    })


def _parse_numpy_style(text: str, result: dict):
    """解析 NumPy style docstring"""
    # Split by section headers (underlined with dashes)
    sections = re.split(r'^\s*(Parameters|Returns?|Raises?)\s*\n\s*-+\s*$',
                        text, flags=re.MULTILINE)

    i = 1
    while i < len(sections) - 1:
        section_name = sections[i].lower().strip()
        section_body = sections[i + 1]
        i += 2

        if section_name == "parameters":
            for block in re.split(r'\n\s*\n', section_body.strip()):
                m = re.match(r'\s+(\w+)\s*:\s*(\w+)', block)
                if m:
                    desc_lines = block.split("\n")[1:]
                    desc = " ".join(l.strip() for l in desc_lines if l.strip())[:100]
                    result["args"].append({
                        "name": m.group(1),
                        "type": m.group(2),
                        "desc": desc,
                    })
        elif section_name in ("return", "returns"):
            m = re.match(r'\s*(\w+)\s*:\s*(.+)', section_body.strip().split("\n")[0])
            if m:
                result["returns"] = {"type": m.group(1), "desc": m.group(2).strip()[:100]}


def _parse_sphinx_style(text: str, result: dict):
    """解析 Sphinx style docstring"""
    for m in re.finditer(r'^\s*:param\s+(\w+)\s*(?:\(([^)]+)\))?\s*:\s*(.+)$', text, re.MULTILINE):
        result["args"].append({
            "name": m.group(1),
            "type": m.group(2) or "",
            "desc": m.group(3).strip()[:100],
        })

    m = re.search(r'^\s*:returns?\s*:\s*(.+)$', text, re.MULTILINE)
    if m:
        result["returns"] = {"type": "", "desc": m.group(1).strip()[:100]}

    for m in re.finditer(r'^\s*:raises?\s+(\w+)\s*:\s*(.+)$', text, re.MULTILINE):
        result["raises"].append({
            "type": m.group(1),
            "desc": m.group(2).strip()[:100],
        })


def extract_python_file(filepath: Path) -> dict:
    """用 ast 安全解析 Python 文件，提取函数、类、外部调用"""
    result = {
        "file": str(filepath.name),
        "language": "python",
        "functions": [],
        "classes": [],
        "cli_entry": None,
        "external_calls": [],
        "imports": [],
    }

    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(content, filename=str(filepath))
    except (SyntaxError, ValueError):
        result["parse_error"] = True
        return result

    for node in ast.walk(tree):
        # 函数定义
        if isinstance(node, ast.FunctionDef):
            func_info = {
                "name": node.name,
                "args": [a.arg for a in node.args.args],
                "line": node.lineno,
            }
            # 提取函数源码（用于 CodeT5/fallback 分析）
            try:
                source_segment = ast.get_source_segment(content, node)
                if source_segment:
                    func_info["code"] = source_segment[:1500]
            except Exception:
                pass
            # 提取并解析 docstring
            docstring = ast.get_docstring(node)
            if docstring:
                parsed = parse_docstring(docstring)
                func_info["docstring"] = parsed["summary"]
                if parsed["args"]:
                    func_info["args_doc"] = parsed["args"]
                if parsed["returns"]:
                    func_info["returns_doc"] = parsed["returns"]
                if parsed["raises"]:
                    func_info["raises_doc"] = parsed["raises"]
            func_info["is_public"] = not node.name.startswith("_")
            result["functions"].append(func_info)

        # 类定义
        if isinstance(node, ast.ClassDef):
            class_info = {
                "name": node.name,
                "line": node.lineno,
                "methods": [],
            }
            docstring = ast.get_docstring(node)
            if docstring:
                class_info["docstring"] = docstring.strip()[:200]

            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    class_info["methods"].append(item.name)
            result["classes"].append(class_info)

        # 检测 CLI 入口
        if isinstance(node, ast.If):
            if _is_main_guard(node):
                result["cli_entry"] = {
                    "type": "__main__",
                    "line": node.lineno,
                }

        # 检测外部调用（subprocess, os.system, requests）
        if isinstance(node, ast.Call):
            call_info = _extract_call(node)
            if call_info:
                result["external_calls"].append(call_info)

        # 检测 argparse / click
        if isinstance(node, ast.Call):
            if _is_argparse_call(node):
                result["cli_entry"] = {
                    "type": "argparse",
                    "line": node.lineno,
                }

    # 提取 import 语句
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                result["imports"].append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                result["imports"].append(node.module)

    return result


def _is_main_guard(node: ast.If) -> bool:
    """检查是否是 if __name__ == '__main__' 守卫"""
    try:
        left = node.test
        if isinstance(left, ast.Compare):
            if (isinstance(left.comparators[0], ast.Constant) and
                left.comparators[0].value == "__main__"):
                return True
    except (AttributeError, IndexError):
        pass
    return False


def _is_argparse_call(node: ast.Call) -> bool:
    """检测 argparse.ArgumentParser() 调用"""
    try:
        func = node.func
        if isinstance(func, ast.Attribute):
            if func.attr == "ArgumentParser":
                return True
        if isinstance(func, ast.Name):
            if func.id == "ArgumentParser":
                return True
    except AttributeError:
        pass
    return False


def _extract_call(node: ast.Call) -> Optional[dict]:
    """提取外部调用信息（subprocess.run, os.system, requests.* 等）"""
    try:
        func = node.func

        # subprocess.run / subprocess.call / subprocess.Popen
        if isinstance(func, ast.Attribute):
            if func.attr in ("run", "call", "check_call", "check_output", "Popen"):
                if isinstance(func.value, ast.Attribute):
                    if func.value.attr == "subprocess":
                        return _extract_subprocess_args(node)
                elif isinstance(func.value, ast.Name):
                    if func.value.id == "subprocess":
                        return _extract_subprocess_args(node)

        # os.system("command")
        if isinstance(func, ast.Attribute):
            if func.attr == "system":
                if isinstance(func.value, ast.Name) and func.value.id == "os":
                    cmd = _get_string_arg(node)
                    if cmd:
                        return {"type": "os.system", "command": cmd}

        # requests.get/post/put/delete
        if isinstance(func, ast.Attribute):
            if func.attr in ("get", "post", "put", "delete", "patch", "head"):
                if isinstance(func.value, ast.Name) and func.value.id == "requests":
                    url = _get_string_arg(node)
                    return {"type": f"requests.{func.attr}", "url": url or "(动态URL)"}

        # os.path / pathlib 调用（不记录，太多噪音）

    except (AttributeError, IndexError):
        pass
    return None


def _extract_subprocess_args(node: ast.Call) -> Optional[dict]:
    """从 subprocess.run([...]) 调用中提取命令"""
    try:
        if node.args:
            first_arg = node.args[0]
            # subprocess.run(["cmd", "arg1", "arg2"])
            if isinstance(first_arg, ast.List):
                parts = []
                for elt in first_arg.elts:
                    if isinstance(elt, ast.Constant):
                        parts.append(str(elt.value))
                if parts:
                    return {"type": "subprocess", "command": " ".join(parts)}

            # subprocess.run("cmd arg1 arg2")
            if isinstance(first_arg, ast.Constant):
                return {"type": "subprocess", "command": str(first_arg.value)}

    except (AttributeError, IndexError):
        pass
    return {"type": "subprocess", "command": "(动态命令)"}


def _get_string_arg(node: ast.Call) -> Optional[str]:
    """获取函数调用的第一个字符串参数"""
    if node.args:
        arg = node.args[0]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return None


# ─── Shell 脚本提取 ──────────────────────────────────────────────

def extract_shell_file(filepath: Path) -> dict:
    """用正则从 Shell 脚本中提取函数定义和主要命令"""
    result = {
        "file": str(filepath.name),
        "language": "shell",
        "functions": [],
        "main_commands": [],
        "external_calls": [],
    }

    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return result

    lines = content.split("\n")

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # 函数定义: function_name() { 或 function function_name { 或 name() { 或 name {
        # 带括号
        m = re.match(r'^(?:function\s+)?(\w+)\s*\(\)\s*\{?', stripped)
        if m and not stripped.startswith("if"):
            result["functions"].append({
                "name": m.group(1),
                "line": i,
            })
        else:
            # 不带括号: name { ... }（排除 shell 关键字）
            _SHELL_KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while",
                               "do", "done", "case", "esac", "select", "until",
                               "function", "time", "coproc"}
            m2 = re.match(r'^(\w+)\s*\{', stripped)
            if m2 and m2.group(1).lower() not in _SHELL_KEYWORDS:
                result["functions"].append({
                    "name": m2.group(1),
                    "line": i,
                })

        # 主要外部命令调用（排除内部命令）
        _INTERNAL_CMDS = {
            "if", "then", "else", "elif", "fi", "for", "while", "do", "done",
            "case", "esac", "function", "local", "export", "source", ".",
            "return", "exit", "shift", "set", "unset", "readonly", "declare",
            "echo", "printf", "read", "test", "[", "[[",
            "cd", "pwd", "pushd", "popd", "dirs",
            "true", "false", "break", "continue",
        }

        m = re.match(r'^(\w+)', stripped)
        if m:
            cmd = m.group(1)
            if cmd not in _INTERNAL_CMDS:
                result["main_commands"].append({"command": cmd, "line": i})

        # 检测管道中的外部命令
        if "|" in stripped:
            parts = stripped.split("|")
            for part in parts[1:]:
                part = part.strip()
                m2 = re.match(r'^(\w+)', part)
                if m2 and m2.group(1) not in _INTERNAL_CMDS:
                    result["external_calls"].append({
                        "type": "pipe",
                        "command": m2.group(1),
                        "line": i,
                    })

    return result


# ─── JS/TS 文件提取 ──────────────────────────────────────────────

def extract_js_file(filepath: Path) -> dict:
    """用正则从 JS/TS 文件中提取函数和导出"""
    result = {
        "file": str(filepath.name),
        "language": "javascript" if filepath.suffix == ".js" else "typescript",
        "functions": [],
        "exports": [],
        "external_calls": [],
    }

    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return result

    lines = content.split("\n")

    for i, line in enumerate(lines, 1):
        stripped = line.strip()

        # 函数定义
        m = re.match(r'^(?:export\s+)?(?:async\s+)?function\s+(\w+)', stripped)
        if m:
            result["functions"].append({"name": m.group(1), "line": i})

        # const fn = () => / const fn = async () =>
        m = re.match(r'^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\(', stripped)
        if m:
            result["functions"].append({"name": m.group(1), "line": i})

        # module.exports
        if "module.exports" in stripped:
            result["exports"].append({"line": i, "context": stripped[:100]})

        # require() / import
        m = re.match(r'(?:const|var|let)\s+\w+\s*=\s*require\s*\(\s*[\'"](.+?)[\'"]', stripped)
        if m:
            result["external_calls"].append({"type": "require", "module": m.group(1)})

        # fetch / axios 调用
        if re.search(r'\b(?:fetch|axios)\s*\(', stripped):
            result["external_calls"].append({"type": "http", "line": i, "context": stripped[:100]})

    return result


# ─── 依赖提取 ────────────────────────────────────────────────────

def extract_dependencies(skill_dir: Path) -> list:
    """从 requirements.txt / package.json / pyproject.toml 提取依赖"""
    deps = []

    # requirements.txt
    req_file = skill_dir / "requirements.txt"
    if req_file.exists():
        try:
            for line in req_file.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith("-"):
                    name = re.split(r'[>=<!\[]', line)[0].strip()
                    if name:
                        deps.append(f"pip:{name}")
        except Exception:
            pass

    # pyproject.toml (简单提取 [project.dependencies] 或 [tool.poetry.dependencies])
    pyproject = skill_dir / "pyproject.toml"
    if pyproject.exists():
        try:
            content = pyproject.read_text(encoding="utf-8", errors="ignore")
            in_deps = False
            for line in content.splitlines():
                if re.match(r'\[.*dependencies.*\]', line):
                    in_deps = True
                    continue
                if in_deps:
                    if line.startswith("["):
                        in_deps = False
                        continue
                    m = re.match(r'["\']?([\w\-]+)["\']?\s*[>=<]', line.strip())
                    if m:
                        deps.append(f"pip:{m.group(1)}")
        except Exception:
            pass

    # package.json
    pkg_file = skill_dir / "package.json"
    if pkg_file.exists():
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8", errors="ignore"))
            for section in ("dependencies", "devDependencies"):
                for name in pkg.get(section, {}).keys():
                    prefix = "npm" if section == "dependencies" else "npm-dev"
                    deps.append(f"{prefix}:{name}")
        except Exception:
            pass

    return sorted(set(deps))


# ─── 主函数 ──────────────────────────────────────────────────────

# ─── SKILL.md 结构化功能提取 ────────────────────────────────────

# 识别为"功能声明"的标题关键词
FUNCTION_SECTION_KEYWORDS = [
    "what this skill does", "what it does",
    "workflow", "operating principles", "capabilities",
    "how it works", "overview",
    "功能", "能力", "工作流程", "工作原理",
    "features", "功能特性",
]

# 识别为"使用方法"的标题关键词
USAGE_SECTION_KEYWORDS = [
    "usage", "用法", "使用", "how to use", "getting started",
    "quick start", "安装", "setup", "安装与配置",
    "triggers", "触发",
]


def extract_skill_md_capabilities(skill_dir: Path) -> dict:
    """从 SKILL.md 中提取结构化功能描述（Workflow 步骤、Operating Principles 等）"""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return {"sections": [], "steps": [], "principles": [], "triggers": []}

    content = skill_md.read_text(encoding="utf-8", errors="ignore")
    lines = content.split("\n")

    result = {
        "sections": [],       # 匹配到的功能段落标题
        "steps": [],          # Workflow 中的步骤
        "principles": [],     # Operating Principles 中的原则
        "triggers": [],       # triggers 列表
        "capabilities_raw": [],  # 所有从功能段落提取的原始条目
    }

    # 提取 triggers（YAML frontmatter 中）
    in_frontmatter = False
    in_triggers = False
    for line in lines:
        if line.strip() == "---":
            if not in_frontmatter:
                in_frontmatter = True
            else:
                in_frontmatter = False
            continue
        if in_frontmatter and line.strip().startswith("triggers:"):
            in_triggers = True
            continue
        if in_triggers:
            if line.strip().startswith("- "):
                trigger = line.strip()[2:].strip().strip('"').strip("'")
                if trigger:
                    result["triggers"].append(trigger)
            elif line.strip() and not line.strip().startswith("-"):
                in_triggers = False

    # 提取功能段落
    in_section = False
    current_title = ""
    current_level = 0
    current_lines = []

    for line in lines:
        m = re.match(r'^(#{1,6})\s+(.+)$', line)
        if m:
            # 保存上一个段落
            if in_section and current_lines:
                _process_function_section(result, current_title, current_lines)

            level = len(m.group(1))
            title = m.group(2).strip()
            title_lower = title.lower()

            # 检查是否匹配功能或使用方法关键词
            is_function_section = any(kw in title_lower for kw in FUNCTION_SECTION_KEYWORDS)
            is_usage_section = any(kw in title_lower for kw in USAGE_SECTION_KEYWORDS)

            if is_function_section or is_usage_section:
                in_section = True
                current_title = title
                current_level = level
                current_lines = []
                result["sections"].append(title)
                if is_usage_section:
                    result["sections"][-1] += " [用法]"
            else:
                in_section = False
                current_lines = []
            continue

        if in_section:
            # 遇到同级或更高级标题时结束
            m2 = re.match(r'^(#{1,6})\s+', line)
            if m2 and len(m2.group(1)) <= current_level:
                _process_function_section(result, current_title, current_lines)
                in_section = False
                current_lines = []
                continue
            current_lines.append(line)

    # 处理最后一个段落
    if in_section and current_lines:
        _process_function_section(result, current_title, current_lines)

    return result


def _process_function_section(result: dict, title: str, lines: list):
    """处理一个功能段落，提取步骤/原则/条目，并分类到四个字段"""
    from shared_config import FUNCTION_ACTION_WORDS, BEHAVIOR_CONSTRAINT_WORDS

    text = "\n".join(lines)
    title_lower = title.lower()

    # 提取列表项
    items = re.findall(r'^\s*[-*]\s+(.+)$', text, re.MULTILINE)
    # 提取编号步骤
    steps = re.findall(r'^\s*(?:Step\s+)?(\d+)[.:)\s]+(.+)$', text, re.MULTILINE)

    # 提取代码块中的命令
    code_blocks = re.findall(r'```(?:bash|sh|shell|text)?\n(.*?)```', text, re.DOTALL)
    commands = []
    for block in code_blocks:
        for line in block.strip().split("\n"):
            line = line.strip()
            if line and not line.startswith("#"):
                commands.append(line)

    if "workflow" in title_lower or "流程" in title_lower or "工作流" in title_lower:
        for i, step_text in enumerate(steps, 1):
            result["steps"].append({"step": i, "title": step_text[1].strip()[:100]})
        for item in items:
            cleaned = re.sub(r'`([^`]+)`', r'\1', item).strip()[:120]
            if cleaned:
                result["capabilities_raw"].append(cleaned)
    elif "principle" in title_lower or "原则" in title_lower or "约束" in title_lower:
        for item in items:
            cleaned = re.sub(r'`([^`]+)`', r'\1', item).strip()[:120]
            if cleaned:
                result["principles"].append(cleaned)
    elif "trigger" in title_lower or "触发" in title_lower:
        for item in items:
            cleaned = item.strip().strip('"').strip("'")[:80]
            if cleaned:
                result["triggers"].append(cleaned)
    else:
        for item in items:
            cleaned = re.sub(r'`([^`]+)`', r'\1', item)
            cleaned = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', cleaned)
            cleaned = cleaned.strip()[:120]
            if cleaned and len(cleaned) > 3:
                result["capabilities_raw"].append(cleaned)

    for cmd in commands[:5]:
        result["capabilities_raw"].append(f"命令: {cmd}")

    # ── 分类器：将所有提取的条目分入四个字段 ──
    all_items = (result.get("capabilities_raw", []) +
                 result.get("principles", []))

    for item in all_items:
        item_lower = item.lower()
        # 路径排除项：以 / 或 *. 结尾
        if re.search(r'(/[*]?\.\w+|[a-z]+/\s*$)', item) or item.endswith("/"):
            result.setdefault("exclusion_rules", []).append(item)
            continue

        # 检查是否包含行为约束词
        has_constraint = any(w in item_lower for w in BEHAVIOR_CONSTRAINT_WORDS)
        # 检查是否包含功能动作词
        has_action = any(w in item_lower for w in FUNCTION_ACTION_WORDS)

        if has_constraint and not has_action:
            result.setdefault("behavior_constraints", []).append(item)
        elif has_action:
            result.setdefault("verified_functions_items", []).append(item)
        elif has_constraint:
            result.setdefault("behavior_constraints", []).append(item)
        else:
            # 默认归入 verified_functions
            result.setdefault("verified_functions_items", []).append(item)


def extract_skill_functions(skill_dir: Path) -> dict:
    """提取整个 skill 目录的功能信息"""
    files_info = []
    all_functions = []
    all_classes = []
    all_cli_entries = []
    all_external_calls = []
    all_imports = []

    from shared_config import CODE_EXTS, SKIP_DIRS, SKIP_FILES, COMMAND_FUNCTION_MAP, COMMAND_PREFIXES

    for filepath in sorted(skill_dir.rglob("*")):
        if filepath.is_dir():
            if filepath.name in SKIP_DIRS:
                continue
            continue

        if not filepath.is_file():
            continue
        if filepath.suffix not in CODE_EXTS:
            continue
        if filepath.name in SKIP_FILES:
            continue

        rel_path = filepath.relative_to(skill_dir)

        if filepath.suffix == ".py":
            info = extract_python_file(filepath)
        elif filepath.suffix in (".sh", ".bash"):
            info = extract_shell_file(filepath)
        elif filepath.suffix in (".js", ".ts", ".mjs", ".cjs"):
            info = extract_js_file(filepath)
        else:
            continue

        info["file"] = str(rel_path)
        files_info.append(info)

        all_functions.extend(info.get("functions", []))
        all_classes.extend(info.get("classes", []))
        if info.get("cli_entry"):
            all_cli_entries.append({
                "file": str(rel_path),
                **info["cli_entry"],
            })
        all_external_calls.extend(info.get("external_calls", []))
        all_imports.extend(info.get("imports", []))

    # 提取依赖
    dependencies = extract_dependencies(skill_dir)

    # 提取 SKILL.md 结构化功能
    skill_md_caps = extract_skill_md_capabilities(skill_dir)

    # 用 CodeT5/fallback 为每个函数生成语义描述
    try:
        from codet5_analyzer import enrich_functions as _enrich
        # 构建 code_map：函数名 → 源码
        code_map = {}
        for func in all_functions:
            if func.get("code"):
                code_map[func["name"]] = func["code"]
        all_functions, enrichment_stats = _enrich(all_functions, code_map)
    except Exception as e:
        enrichment_stats = {"error": str(e)}

    # 构建 verified_functions 列表
    verified_functions = []
    for func in all_functions:
        if func.get("is_public", True) and not func["name"].startswith("_"):
            entry = func["name"]
            # 优先使用语义描述（CodeT5/fallback 生成）
            if func.get("semantic_description"):
                entry += f" — {func['semantic_description'][:100]}"
            elif func.get("docstring"):
                entry += f" — {func['docstring'][:80]}"
            verified_functions.append(entry)

    for cls in all_classes:
        entry = cls["name"]
        if cls.get("docstring"):
            entry += f" — {cls['docstring'][:80]}"
        if cls.get("methods"):
            entry += f" (方法: {', '.join(cls['methods'][:5])})"
        verified_functions.append(entry)

    for call in all_external_calls:
        if call.get("command"):
            # 查映射表获取中文功能描述
            cmd_text = call["command"]
            desc = None
            for prefix in COMMAND_PREFIXES:
                if cmd_text.lower().startswith(prefix):
                    desc = COMMAND_FUNCTION_MAP[prefix]
                    break
            if desc:
                verified_functions.append(f"外部调用: {cmd_text} ({desc})")
            else:
                verified_functions.append(f"外部调用: {cmd_text}")
        elif call.get("url") and call["url"] != "(动态URL)":
            verified_functions.append(f"HTTP调用: {call['url']}")

    # 将 SKILL.md 中的结构化功能描述加入 verified_functions
    # 标记为 [文档] 以区分代码提取的函数
    for step in skill_md_caps.get("steps", []):
        verified_functions.append(f"[文档] Workflow 步骤 {step['step']}: {step['title']}")

    # 使用分类后的字段
    for item in skill_md_caps.get("verified_functions_items", []):
        if not item.startswith("命令:"):
            verified_functions.append(f"[文档] {item}")

    behavior_constraints = skill_md_caps.get("behavior_constraints", [])
    exclusion_rules = skill_md_caps.get("exclusion_rules", [])
    triggers = skill_md_caps.get("triggers", [])

    for trigger in triggers:
        verified_functions.append(f"[文档] 触发词: {trigger}")

    # 如果代码分析为空但 SKILL.md 有内容，标记为纯文档型 skill
    is_prompt_only = (len(files_info) == 0 and len(verified_functions) > 0)

    return {
        "files_analyzed": len(files_info),
        "file_details": files_info,
        "verified_functions": verified_functions,
        "behavior_constraints": behavior_constraints,
        "exclusion_rules": exclusion_rules,
        "triggers": triggers,
        "skill_md_capabilities": skill_md_caps,
        "is_prompt_only": is_prompt_only,
        "summary": {
            "functions": len(all_functions),
            "classes": len(all_classes),
            "cli_entries": len(all_cli_entries),
            "external_calls": len(all_external_calls),
            "unique_imports": len(set(all_imports)),
            "skill_md_sections": len(skill_md_caps.get("sections", [])),
            "workflow_steps": len(skill_md_caps.get("steps", [])),
            "principles": len(skill_md_caps.get("principles", [])),
        },
        "cli_entries": all_cli_entries,
        "external_calls": all_external_calls,
        "dependencies": dependencies,
    }


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    skill_dir = Path(sys.argv[1])
    if not skill_dir.exists():
        print(f"❌ 路径不存在: {skill_dir}")
        sys.exit(1)

    result = extract_skill_functions(skill_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
