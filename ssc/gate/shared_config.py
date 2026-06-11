#!/usr/bin/env python3
"""
Security Skill Gate - Shared Config (SSC embedded)

All scripts import constants from this file.
REGISTRY_DIR points to user data directory, not code directory.
"""

from pathlib import Path
import os

_DATA_DIR = Path(os.environ.get("SSC_DATA_DIR", str(Path(__file__).parent.parent.parent / "data")))
REGISTRY_DIR = _DATA_DIR / "registry"
SKILLS_DIR = Path(os.environ.get("SSC_SKILLS_DIR", str(Path.home() / ".ssc" / "skills")))
GATE_DIR = Path(__file__).parent
HERMES_HOME = _DATA_DIR  # backward compat
BACKUP_DIR = _DATA_DIR / "backups"

CODE_EXTS = {".py", ".js", ".cjs", ".mjs", ".ts", ".sh", ".bash"}
CONFIG_EXTS = {".yaml", ".yml", ".json", ".toml", ".cfg", ".ini", ".env"}
DOC_EXTS = {".md", ".txt", ".csv", ".html", ".css"}
SCANNABLE_EXTS = CODE_EXTS | CONFIG_EXTS | DOC_EXTS

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "registry"}
SKIP_FILES = {
    "threat-patterns.md",
    "security_scan.py",
    "security-scan.py",
    "registry-manager.py",
    "registry_manager.py",
    "shared_config.py",
    "function_extractor.py",
    "consistency_checker.py",
    "update_checker.py",
    "audit-cron.py",
    "audit_cron.py",
    "bandit_scanner.py",
    "tree_sitter_scanner.py",
    "binary_checker.py",
    "supply_chain_checker.py",
    "code_patterns.py",
    "semantic_aligner.py",
}

SKILL_CATEGORIES = {
    "research": ["arxiv", "paper", "search", "scholar", "academic", "research"],
    "devops": ["docker", "kubernetes", "deploy", "ci", "cd", "terraform", "ansible"],
    "security": ["security", "scan", "audit", "vulnerability"],
    "creative": ["image", "video", "audio", "music", "art", "design"],
    "productivity": ["note", "todo", "calendar", "email"],
    "social": ["twitter", "telegram", "discord", "wechat"],
    "data": ["data", "analysis", "visualization", "csv"],
    "code": ["code", "git", "review", "lint", "commit", "contribution", "blame", "diff"],
}

CATEGORY_FEATURE_MATRIX = {
    "research": {"high": ["arxiv", "paper", "scholar", "academic"], "medium": ["research", "search", "citation"], "low": ["abstract", "journal"], "exclude": ["deploy", "docker"]},
    "devops": {"high": ["docker", "kubernetes", "terraform", "ansible"], "medium": ["deploy", "ci", "cd", "pipeline"], "low": ["monitor", "log"], "exclude": ["paper", "arxiv"]},
    "security": {"high": ["security", "audit", "vulnerability", "malware", "cve"], "medium": ["scan", "threat"], "low": ["encrypt", "auth"], "exclude": ["image", "video"]},
    "creative": {"high": ["image", "video", "audio", "music"], "medium": ["art", "design", "photo"], "low": ["sprite", "animation"], "exclude": ["deploy", "docker"]},
    "productivity": {"high": ["todo", "calendar", "email"], "medium": ["note", "task", "reminder"], "low": ["schedule", "planner"], "exclude": ["deploy", "malware"]},
    "social": {"high": ["twitter", "telegram", "discord", "wechat"], "medium": ["slack", "whatsapp"], "low": ["bluesky", "forum"], "exclude": ["deploy", "audit"]},
    "data": {"high": ["data", "analysis", "visualization"], "medium": ["csv", "pandas", "matplotlib"], "low": ["statistics", "plot"], "exclude": ["deploy", "docker"]},
    "code": {"high": ["code", "git", "review"], "medium": ["lint", "commit", "refactor"], "low": ["blame", "diff", "test"], "exclude": ["paper", "arxiv"]},
}

CATEGORY_PRIORITY = ["security", "code", "devops", "data", "research", "productivity", "social", "creative"]

NOISE_PREFIXES = frozenset({"get_", "set_", "is_", "has_", "do_", "_", "__", "test_", "check_", "validate_", "parse_", "format_", "create_", "update_", "delete_", "handle_", "process_"})
NOISE_CLASS_PREFIXES = frozenset({"Test", "Mock", "Fake", "Stub", "Base", "Abstract", "Internal", "_", "__"})
