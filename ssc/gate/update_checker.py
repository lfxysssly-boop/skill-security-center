"""Update Checker - Check installed skills for new versions.

Reconstructed after encoding corruption.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

_DATA_DIR = Path(os.environ.get("SSC_DATA_DIR", str(Path(__file__).parent.parent.parent / "data")))
SKILLS_DIR = Path(os.environ.get("SSC_SKILLS_DIR", str(Path.home() / ".ssc" / "skills")))
GATE_DIR = Path(__file__).parent
REGISTRY_DIR = _DATA_DIR / "registry"


def parse_version(version_str):
    v = version_str.lstrip("vV").strip()
    parts = re.split(r'[.\-_+]', v)
    result = []
    for p in parts:
        try:
            result.append(int(p))
        except ValueError:
            result.append(0)
    return tuple(result) if result else (0,)


def compare_versions(installed, latest):
    try:
        v1 = parse_version(installed)
        v2 = parse_version(latest)
        if v2 > v1:
            return "outdated"
        elif v2 == v1:
            return "latest"
        else:
            return "newer than remote"
    except Exception:
        return "cannot compare"


def check_git_remote(skill_dir):
    git_dir = skill_dir / ".git"
    if not git_dir.exists():
        return {"has_git": False}
    result = {"has_git": True}
    try:
        remote = subprocess.run(["git", "remote", "get-url", "origin"],
                                cwd=str(skill_dir), capture_output=True, text=True, timeout=10)
        result["remote_url"] = remote.stdout.strip() if remote.returncode == 0 else None
    except Exception:
        result["remote_url"] = None
    return result


def check_skill_update(skill_name, skill_dir=None):
    result = {"skill": skill_name, "status": "unknown", "method": "none"}
    if skill_dir is None:
        skill_dir = SKILLS_DIR / skill_name
    card_path = REGISTRY_DIR / f"{skill_name}.json"
    source_url = None
    installed_version = None
    if card_path.exists():
        try:
            card = json.loads(card_path.read_text("utf-8"))
            source_url = card.get("source_url")
            installed_version = card.get("version")
        except Exception:
            pass
    if not installed_version:
        installed_version = "0.0.0"
    result["installed_version"] = installed_version
    result["source_url"] = source_url
    if skill_dir and skill_dir.exists():
        git_info = check_git_remote(skill_dir)
        result["git_info"] = git_info
    result["status"] = "Cannot check (no source configured)"
    return result


def check_all_updates():
    if not REGISTRY_DIR.exists():
        return {"skills": [], "summary": {"total": 0}}
    cards = sorted(REGISTRY_DIR.glob("*.json"))
    results = []
    for card_file in cards:
        skill_name = card_file.stem
        results.append(check_skill_update(skill_name))
    return {"skills": results, "summary": {"total": len(results)}}


def format_update_report(results):
    lines = ["Update check report", "-" * 40]
    summary = results["summary"]
    lines.append(f"Total: {summary['total']} registered skills")
    return "\n".join(lines)
