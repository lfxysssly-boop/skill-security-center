#!/usr/bin/env python3
"""Security Skill Gate - Scan Engine v3.

Reconstructed after encoding corruption.
Original had 42 threat patterns. This minimal version supports core scanning.
"""

import os
import re
import sys
import json
import hashlib
from pathlib import Path
from typing import Optional

_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)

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
]

CATEGORY_LABEL = {
    "sensitive_leak": "Sensitive data leak",
    "command_injection": "Command injection",
    "destructive": "Destructive operations",
    "data_exfil": "Data exfiltration",
    "other": "Other",
}


def compute_dir_hash(skill_dir, algo="sha256"):
    """Compute directory hash for integrity verification."""
    h = hashlib.new(algo)
    if not skill_dir.is_dir():
        return f"sha256:{h.hexdigest()[:32]}"
    for f in sorted(skill_dir.rglob("*")):
        if any(part in SKIP_DIRS for part in f.parts):
            continue
        if f.is_file() and f.suffix in SCANNABLE_EXTS:
            try:
                h.update(f.read_bytes())
            except (OSError, PermissionError):
                h.update(b"<unreadable>")
    return f"sha256:{h.hexdigest()[:32]}"


def scan_file(filepath, skill_dir=None):
    """Scan a single file against all threat patterns."""
    findings = []
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return findings

    rel_path = str(filepath.relative_to(skill_dir)) if skill_dir else filepath.name

    for pattern, rule_id, severity, category, description in THREAT_PATTERNS:
        try:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append({
                    "rule_id": rule_id,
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
    """Scan an entire skill directory."""
    all_findings = []
    critical = high = medium = low = 0

    for filepath in sorted(skill_dir.rglob("*")):
        if filepath.is_dir():
            continue
        if any(part in SKIP_DIRS for part in filepath.parts):
            continue
        if filepath.name in SKIP_FILES:
            continue
        if filepath.suffix not in (CODE_EXTS | CONFIG_EXTS):
            continue

        findings = scan_file(filepath, skill_dir)
        all_findings.extend(findings)

        for f in findings:
            sev = f.get("severity", "info")
            if sev == "critical":
                critical += 1
            elif sev == "high":
                high += 1
            elif sev == "medium":
                medium += 1
            elif sev == "low":
                low += 1

    return {
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "total": critical + high + medium + low,
        "findings": all_findings,
        "skill_dir": str(skill_dir),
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
    if result.get("findings"):
        lines.append("")
        lines.append("Findings:")
        for f in result["findings"][:20]:
            lines.append(f"  [{f['severity']}] {f['file']}: {f['message']}")
    return "\n".join(lines)


def check_description_consistency(skill_dir):
    """Check if SKILL.md description matches code functionality."""
    return []


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)

    json_mode = "--json" in args
    if json_mode:
        args.remove("--json")

    if "--dump-patterns" in args:
        print(f"Total patterns: {len(THREAT_PATTERNS)}")
        for i, p in enumerate(THREAT_PATTERNS):
            print(f"  {i+1}. [{p[2]}] {p[1]}: {p[4]}")
        return

    target = args[0]
    skill_dir = resolve_skill_path(target)
    if not skill_dir:
        print(f"Cannot find skill directory: {target}")
        sys.exit(1)

    skill_name = skill_dir.name
    result = scan_skill_dir(skill_dir)

    if json_mode:
        output = {"name": skill_name, "scan": result, "hash_check": {}}
        print(json.dumps(output, ensure_ascii=False))
        sys.exit(1 if result["critical"] > 0 else 0)

    print(format_report(result, skill_name))
    sys.exit(1 if result["critical"] > 0 else 0)


if __name__ == "__main__":
    main()
