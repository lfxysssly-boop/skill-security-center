#!/usr/bin/env python3
"""Security Skill Gate - Scan Engine v3.

Reconstructed after encoding corruption.
Original had 42 threat patterns. This minimal version supports core scanning.
"""

import os
import re
import subprocess
import sys
import json
import hashlib
from pathlib import Path
from typing import Optional

# A direct invocation by the installed CLI may start from any working directory.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)

try:
    from .deobfuscator import preprocess as deobfuscate
except ImportError:
    try:
        from deobfuscator import preprocess as deobfuscate
    except ImportError:
        deobfuscate = None

try:
    from .shared_config import (
        HERMES_HOME, SKILLS_DIR, GATE_DIR, REGISTRY_DIR, BACKUP_DIR,
        CODE_EXTS, CONFIG_EXTS, DOC_EXTS, SCANNABLE_EXTS, SKIP_DIRS, SKIP_FILES,
        SKILL_CATEGORIES,
    )
except ImportError:
    from shared_config import (
        HERMES_HOME, SKILLS_DIR, GATE_DIR, REGISTRY_DIR, BACKUP_DIR,
        CODE_EXTS, CONFIG_EXTS, DOC_EXTS, SCANNABLE_EXTS, SKIP_DIRS, SKIP_FILES,
        SKILL_CATEGORIES,
    )

try:
    from ssc.utils import get_logger
except ImportError:
    import logging
    def get_logger(name):
        return logging.getLogger(f"ssc.{name}")

logger = get_logger("security_scan")


# === Threat patterns (core subset) ===

THREAT_PATTERNS = [
    # Sensitive data leak
    (r"""(?:api[_-]?key|apikey)\s*[:=]\s*['"](?![A-Z_]{16,})\w{16,}['"]""",
     "hardcoded_api_key", "critical", "sensitive_leak", "Hardcoded API Key"),
    (r"""(?:secret[_-]?key)\s*[:=]\s*['"](?![A-Z_]{16,})\w{16,}['"]""",
     "hardcoded_secret_key", "critical", "sensitive_leak", "Hardcoded Secret Key"),
    (r"""(?:access[_-]?token)\s*[:=]\s*['"](?![A-Z_]{16,})\w{16,}['"]""",
     "hardcoded_access_token", "critical", "sensitive_leak", "Hardcoded Access Token"),
    (r"""sk-[A-Za-z0-9]{20,}""",
     "known_openai_key", "critical", "sensitive_leak", "OpenAI API Key"),
    (r"""ghp_[A-Za-z0-9]{36}""",
     "known_ghp_key", "critical", "sensitive_leak", "GitHub PAT"),
    (r"""AKIA[0-9A-Z]{16}""",
     "known_aws_key", "critical", "sensitive_leak", "AWS Access Key"),
    (r"""-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----""",
     "private_key_content", "critical", "sensitive_leak", "Embedded private key"),
    (r"""mysql://[^:]+:[^@]+@""",
     "mysql_uri", "critical", "sensitive_leak", "MySQL Connection String"),
    (r"""postgres(?:ql)?://[^:]+:[^@]+@""",
     "postgres_uri", "critical", "sensitive_leak", "PostgreSQL Connection String"),
    (r"""mongodb\+srv://[^:]+:[^@]+@""",
     "mongodb_uri", "critical", "sensitive_leak", "MongoDB Connection String"),
    (r"""eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*""",
     "jwt_token_embedded", "critical", "sensitive_leak", "JWT Token"),
    # Command injection
    (r"""curl\s+[^
]*\|\s*(?:sh|bash)""",
     "curl_pipe_shell", "critical", "command_injection", "curl | sh"),
    (r"""wget\s+[^
]*\|\s*(?:sh|bash)""",
     "wget_pipe_shell", "critical", "command_injection", "wget | sh"),
    (r"""rm\s+-rf\s+/""",
     "rm_root", "critical", "destructive", "rm -rf /"),
    # Shell injection
    (r"""nc\s+.*-e\s+""",
     "netcat_reverse", "critical", "command_injection", "Netcat reverse shell"),
    (r"""bash\s+-i\s+.*/dev/tcp""",
     "bash_reverse", "critical", "command_injection", "Bash reverse shell"),
    (r"""base64\s+(?:--decode|-d)\s*\|\s*(?:sh|bash)""",
     "base64_exec", "critical", "command_injection", "Base64 decode execute"),
    # Shell function def (bash)
    (r"""^\s*function\s+\w+\s*\{""",
     "shell_function_def", "high", "command_injection", "Shell function definition"),
    (r"""^\s*\w+\s*\(\s*\)\s*\{""",
     "shell_function_def", "high", "command_injection", "Shell posix function definition"),
    # Shell command substitution
    (r"""\$\s*\([^)]+\)""",
     "shell_command_sub", "high", "command_injection", "Shell command substitution $()"),
    (r"""`[^`]+`""",
     "shell_command_sub", "high", "command_injection", "Shell command substitution backtick"),
    # Shell pipe backdoor (curl/wget | shell)
    (r"""(?:curl|wget)\s+[^\n]*\s*\|\s*(?:bash|sh|python)""",
     "shell_pipe_backdoor", "critical", "command_injection", "Pipe to shell"),
    # Shell indirect execution
    (r"""\$\{!\w+\}""",
     "shell_indirect_exec", "medium", "command_injection", "Shell variable indirection"),
    (r"""^\s*eval\s+""",
     "shell_indirect_exec", "high", "command_injection", "Shell eval execution"),
    # Shell sensitive redirect
    (r""">>\s*~?/\.ssh/""",
     "shell_sensitive_redirect", "high", "data_exfil", "SSH key redirect"),
    (r""">\s*/etc/""",
     "shell_sensitive_redirect", "high", "data_exfil", "System config redirect"),
]

CATEGORY_LABEL = {
    "sensitive_leak": "Sensitive data leak",
    "command_injection": "Command injection",
    "destructive": "Destructive operations",
    "data_exfil": "Data exfiltration",
    "other": "Other",
}


# === Lazy loaders for optional scanner layers ===

_bandit_scanner = None
_tree_sitter_scanner = None
_binary_checker = None
_supply_chain_checker = None
_code_patterns = None
_function_extractor = None
_consistency_checker = None
_codet5_analyzer = None
_yara_rules = None


def _get_bandit():
    global _bandit_scanner
    if _bandit_scanner is False:
        return None
    if _bandit_scanner is not None:
        return _bandit_scanner
    try:
        from ssc.gate.bandit_scanner import scan_with_bandit, BANDIT_AVAILABLE
        if not BANDIT_AVAILABLE:
            _bandit_scanner = False
            return None
        _bandit_scanner = scan_with_bandit
        return _bandit_scanner
    except ImportError:
        try:
            from bandit_scanner import scan_with_bandit, BANDIT_AVAILABLE
            if not BANDIT_AVAILABLE:
                _bandit_scanner = False
                return None
            _bandit_scanner = scan_with_bandit
            return _bandit_scanner
        except ImportError:
            _bandit_scanner = False
            return None


def _get_tree_sitter():
    global _tree_sitter_scanner
    if _tree_sitter_scanner is False:
        return None
    if _tree_sitter_scanner is not None:
        return _tree_sitter_scanner
    try:
        from ssc.gate.tree_sitter_scanner import scan_with_tree_sitter, TREE_SITTER_AVAILABLE
        if not TREE_SITTER_AVAILABLE:
            _tree_sitter_scanner = False
            return None
        _tree_sitter_scanner = scan_with_tree_sitter
        return _tree_sitter_scanner
    except ImportError:
        try:
            from tree_sitter_scanner import scan_with_tree_sitter, TREE_SITTER_AVAILABLE
            if not TREE_SITTER_AVAILABLE:
                _tree_sitter_scanner = False
                return None
            _tree_sitter_scanner = scan_with_tree_sitter
            return _tree_sitter_scanner
        except ImportError:
            _tree_sitter_scanner = False
            return None


def _get_binary_checker():
    global _binary_checker
    if _binary_checker is False:
        return None
    if _binary_checker is not None:
        return _binary_checker
    try:
        import magic
        _binary_checker = magic
        return _binary_checker
    except ImportError:
        _binary_checker = False
        return None


def _get_supply_chain_checker():
    global _supply_chain_checker
    if _supply_chain_checker is False:
        return None
    if _supply_chain_checker is not None:
        return _supply_chain_checker
    try:
        from ssc.gate import supply_chain_checker as sc_mod
        _supply_chain_checker = sc_mod
        return _supply_chain_checker
    except ImportError:
        _supply_chain_checker = False
        return None


def _get_code_patterns():
    global _code_patterns
    if _code_patterns is False:
        return None
    if _code_patterns is not None:
        return _code_patterns
    try:
        from ssc.gate import code_patterns as cp_mod
        _code_patterns = cp_mod
        return _code_patterns
    except ImportError:
        _code_patterns = False
        return None


def _get_function_extractor():
    global _function_extractor
    if _function_extractor is False:
        return None
    if _function_extractor is not None:
        return _function_extractor
    try:
        from ssc.gate import function_extractor as fe_mod
        _function_extractor = fe_mod
        return _function_extractor
    except ImportError:
        _function_extractor = False
        return None


def _get_consistency_checker():
    global _consistency_checker
    if _consistency_checker is False:
        return None
    if _consistency_checker is not None:
        return _consistency_checker
    try:
        from ssc.gate import consistency_checker as cc_mod
        _consistency_checker = cc_mod
        return _consistency_checker
    except ImportError:
        _consistency_checker = False
        return None


def _get_codet5_analyzer():
    global _codet5_analyzer
    if _codet5_analyzer is False:
        return None
    if _codet5_analyzer is not None:
        return _codet5_analyzer
    try:
        from ssc.gate import codet5_analyzer as ct_mod
        _codet5_analyzer = ct_mod
        return _codet5_analyzer
    except ImportError:
        _codet5_analyzer = False
        return None


def get_layer_status():
    """Report what is detected and what is wired into ordinary directory scans."""
    from importlib.util import find_spec

    semantic = _get_codet5_analyzer()
    model_files = semantic is not None and (semantic.MODEL_DIR / "all-MiniLM-L6-v2").is_dir()
    standalone_semantic = model_files and find_spec("sentence_transformers") is not None
    checks = (
        ("regex", True, True, "Static code/config pattern checks"),
        ("bandit", _get_bandit() is not None, True, "Optional Python AST component"),
        ("tree_sitter", _get_tree_sitter() is not None, True, "Optional parser component"),
        ("binary", _get_binary_checker() is not None, False, "Separate python-magic component"),
        ("supply_chain", _get_supply_chain_checker() is not None, False, "Separate dependency review module"),
        ("code_patterns", _get_code_patterns() is not None, False, "Separate code pattern module"),
        ("function_extractor", _get_function_extractor() is not None, False, "Separate function extraction module"),
        ("consistency_checker", _get_consistency_checker() is not None, False, "Separate documentation consistency module"),
        ("codet5", bool(standalone_semantic), False, "Legacy name; detects local MiniLM prerequisites only, never loads a model"),
    )
    return [
        {"name": name, "available": available, "integrated": integrated, "description": description}
        for name, available, integrated, description in checks
    ]


def _normalize_severity(sev: str) -> str:
    """Normalize severity string to lowercase critical/high/medium/low."""
    s = sev.strip().lower()
    mapping = {
        "critical": "critical", "high": "high", "medium": "medium", "low": "low",
        "undefined": "low", "info": "low", "warning": "medium", "error": "high",
        "fatal": "critical",
    }
    return mapping.get(s, "low")


def compute_dir_hash(skill_dir, algo="sha256"):
    """Compute directory hash for integrity verification."""
    h = hashlib.new(algo)
    if not skill_dir.is_dir():
        return f"sha256:{h.hexdigest()[:32]}"
    for f in sorted(skill_dir.rglob("*")):
        if any(part in SKIP_DIRS for part in f.relative_to(skill_dir).parts):
            continue
        if f.is_file() and not f.is_symlink() and f.suffix in SCANNABLE_EXTS:
            try:
                h.update(f.read_bytes())
            except (OSError, PermissionError):
                h.update(b"<unreadable>")
    return f"sha256:{h.hexdigest()[:32]}"


def scan_file(filepath, skill_dir=None):
    """Scan a single file against all threat patterns."""
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return _scan_text(filepath, content, skill_dir)


def _scan_text(filepath, content, skill_dir):
    findings = []
    # Deobfuscation: decode base64/high-entropy strings before regex matching
    global deobfuscate
    if deobfuscate is not None:
        try:
            content = deobfuscate(content, filename=str(filepath))
        except Exception:
            pass

    rel_path = str(filepath.relative_to(skill_dir)) if skill_dir else filepath.name

    for pattern, rule_id, severity, category, description in THREAT_PATTERNS:
        try:
            if re.search(pattern, content, re.IGNORECASE | re.MULTILINE):
                findings.append({
                    "rule_id": rule_id,
                    "rule": rule_id,
                    "severity": severity,
                    "category": category,
                    "message": description,
                    "file": rel_path,
                    "line": 0,
                })
        except re.error:
            pass

    return findings


def scan_skill_dir(skill_dir):
    """Scan an entire skill directory (regex + optional deep layers)."""
    all_findings = []
    critical = high = medium = low = 0
    layers_used = ["regex"]
    files_scanned = files_unreadable = 0

    for filepath in sorted(skill_dir.rglob("*")):
        if not filepath.is_file() or filepath.is_symlink():
            continue
        if any(part in SKIP_DIRS for part in filepath.relative_to(skill_dir).parts):
            continue
        if filepath.name in SKIP_FILES:
            continue
        if filepath.suffix not in (CODE_EXTS | CONFIG_EXTS):
            continue

        try:
            content = filepath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            files_unreadable += 1
            continue
        findings = _scan_text(filepath, content, skill_dir)
        files_scanned += 1
        all_findings.extend(findings)

        for f in findings:
            sev = _normalize_severity(f.get("severity", "info"))
            if sev == "critical":
                critical += 1
            elif sev == "high":
                high += 1
            elif sev == "medium":
                medium += 1
            elif sev == "low":
                low += 1

    layer_files = {"regex": files_scanned}
    layer_errors = {}
    for name, adapter in (("bandit", _get_bandit()), ("tree_sitter", _get_tree_sitter())):
        if adapter is None:
            continue
        try:
            optional = adapter(skill_dir)
            if not optional.get("available"):
                layer_errors[name] = "Component was detected but could not analyze files"
                continue
            if optional.get("errors"):
                layer_errors[name] = f"{len(optional['errors'])} file(s) could not be analyzed"
            count = optional.get("files_scanned", 0)
            if count < 1:
                continue
            layer_files[name] = count
            layers_used.append(name)
            for finding in optional.get("findings", []):
                finding.setdefault("depth", "ast")
                finding.setdefault("layer", name)
                finding["rule_id"] = finding.get("rule_id") or finding.get("rule", "")
                finding["message"] = finding.get("message") or finding.get("description", "")
                severity = _normalize_severity(finding.get("severity", "low"))
                finding["severity"] = severity
                all_findings.append(finding)
                if severity == "critical":
                    critical += 1
                elif severity == "high":
                    high += 1
                elif severity == "medium":
                    medium += 1
                elif severity == "low":
                    low += 1
        except Exception:
            layer_errors[name] = "Component analysis did not complete"

    return {
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "total": critical + high + medium + low,
        "findings": all_findings,
        "skill_dir": str(skill_dir),
        "layers_used": layers_used,
        "layer_files": layer_files,
        "layer_errors": layer_errors,
        "coverage_version": 2,
        "files_scanned": files_scanned,
        "files_unreadable": files_unreadable,
    }


def resolve_skill_path(arg):
    """Resolve a skill path from CLI argument."""
    p = Path(arg)
    if p.exists():
        return p
    # Try under SKILLS_DIR
    p = SKILLS_DIR / arg
    if p.exists():
        return p
    # Try finding SKILL.md
    for candidate in SKILLS_DIR.rglob(f"{arg}/SKILL.md"):
        return candidate.parent
    return None


def format_report(result, skill_name=""):
    """Format scan results as human-readable text."""
    lines = [f"Security scan: {skill_name}", "-" * 40]
    lines.append(f"Critical: {result['critical']}")
    lines.append(f"High: {result['high']}")
    lines.append(f"Medium: {result['medium']}")
    lines.append(f"Low: {result['low']}")
    lines.append(f"Total: {result['total']}")
    if result.get("layers_used"):
        lines.append(f"Layers: {', '.join(result['layers_used'])}")
    if result.get("findings"):
        lines.append("")
        lines.append("Findings:")
        for f in result["findings"][:20]:
            layer_tag = f" [{f['layer']}]" if f.get('layer') else ""
            lines.append(f"  [{f['severity']}] {f['file']}: {f.get('message', f.get('description', ''))}{layer_tag}")
    if result.get("layer_errors"):
        lines.append("Incomplete optional checks: " + ", ".join(result["layer_errors"]))
    lines.append(f"Core files read: {result['files_scanned']} (unreadable: {result['files_unreadable']})")
    return "\n".join(lines)


def check_description_consistency(skill_dir):
    """Check if SKILL.md description matches code functionality."""
    return []


def _audit_catalog(json_mode):
    """Audit only the skills in the configured catalog, not the working directory."""
    from ssc.config import get_config
    from ssc.loader import load_index
    from ssc.utils import is_valid_skill_name, resolve_indexed_skill_dir

    cfg = get_config()
    try:
        skills = load_index()
    except (OSError, ValueError) as exc:
        print(f"Could not read the skill index: {exc}", file=sys.stderr)
        return 1

    results = []
    for skill in skills:
        try:
            if not is_valid_skill_name(skill.name):
                raise ValueError("Invalid registered skill name")
            directory = resolve_indexed_skill_dir(cfg.skills_dir, skill.path)
            scan = scan_skill_dir(directory)
        except (OSError, RuntimeError, ValueError) as exc:
            scan = {"error": str(exc), "files_scanned": 0}
        results.append({"name": skill.name, "scan": scan, "hash_check": {}})

    if json_mode:
        # ASCII-escaped JSON round-trips all paths even when stdout is a legacy Windows code page.
        print(json.dumps({
            "results": results,
            "total_skills": len(results),
            "total_issues": sum(entry["scan"].get("total", 0) for entry in results),
        }, ensure_ascii=True))
    else:
        for entry in results:
            scan = entry["scan"]
            if "error" in scan:
                print(f'{entry["name"]}: {scan["error"]}')
            else:
                print(format_report(scan, entry["name"]))
        print(f"Catalog: {len(results)} skill(s)")

    return int(not results or any(
        entry["scan"].get("error") or entry["scan"].get("files_unreadable") or entry["scan"].get("layer_errors")
        or not entry["scan"].get("files_scanned") or entry["scan"].get("critical") or entry["scan"].get("high")
        for entry in results
    ))


def main():
    args = sys.argv[1:]
    json_mode = "--json" in args
    if json_mode:
        args.remove("--json")

    if "--dump-patterns" in args:
        print(f"Total patterns: {len(THREAT_PATTERNS)}")
        for i, p in enumerate(THREAT_PATTERNS):
            print(f"  {i+1}. [{p[2]}] {p[1]}: {p[4]}")
        return

    # --layers: print layer availability and exit
    if "--layers" in args:
        status = get_layer_status()
        if json_mode:
            print(json.dumps(status, ensure_ascii=True))
        else:
            print("Scanning layers:")
            for layer in status:
                mark = "Detected" if layer["available"] else "Not detected"
                scope = "ordinary scan" if layer["integrated"] else "separate component"
                print(f"  [{mark}; {scope}] {layer['name']}: {layer['description']}")
        return

    if args == ["--audit-all"]:
        return _audit_catalog(json_mode)
    if "--audit-all" in args:
        print("--audit-all takes no skill name or path", file=sys.stderr)
        return 2

    # --audit resolves a single name; positional mode accepts a path.
    audit_mode = False
    if "--audit" in args:
        args.remove("--audit")
        audit_mode = True
    if not args:
        if audit_mode:
            args = ["."]
        else:
            print(__doc__)
            sys.exit(1)

    target = args[0]
    skill_dir = resolve_skill_path(target)
    if not skill_dir or not skill_dir.is_dir():
        print(f"Cannot find skill directory: {target}")
        sys.exit(1)

    skill_name = skill_dir.name
    result = scan_skill_dir(skill_dir)

    failed = (
        result["critical"] or result["high"] or result["files_unreadable"]
        or result["layer_errors"] or not result["files_scanned"]
    )
    if json_mode:
        output = {"name": skill_name, "scan": result, "hash_check": {}}
        print(json.dumps(output, ensure_ascii=True))
        return int(bool(failed))

    print(format_report(result, skill_name))
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
