"""Explicit local skill registration; no downloads, execution or trust changes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ssc.config import Config, get_config
from ssc.local_files import lock_record, write_json
from ssc.utils import is_valid_skill_name, resolve_indexed_skill_dir


def read_catalog(path: Path) -> dict:
    """Parse an index without changing its extra fields."""
    if path.is_symlink():
        raise ValueError("Use a regular local .index.json file")
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, dict) or not isinstance(document.get("skills"), list):
        raise ValueError("The index must be a JSON object with a skills list")
    seen = set()
    for entry in document["skills"]:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in ("name", "path")):
            raise ValueError("Each skill index entry must have a name and path")
        key = entry["name"].casefold()
        if key in seen:
            raise ValueError("Duplicate skill names in .index.json")
        seen.add(key)
    return document


def add_to_catalog(cfg: Config, name: str, path: str, category: str, description: str, tags: list[str]) -> str:
    if not is_valid_skill_name(name):
        raise ValueError("Skill name must use letters, digits, hyphens or underscores")
    root = cfg.skills_dir.resolve()
    directory = resolve_indexed_skill_dir(root, path)
    indexed_path = (directory.relative_to(root) / "SKILL.md").as_posix()

    with lock_record(cfg.index_path):
        try:
            document = read_catalog(cfg.index_path)
            existed = True
        except FileNotFoundError:
            document = {"skills": []}
            existed = False
        if any(row["name"].casefold() == name.casefold() for row in document["skills"]):
            raise ValueError("This skill name is already registered; the index was not changed")
        document["skills"].append(
            {"name": name, "path": indexed_path, "category": category, "description": description, "tags": tags}
        )
        write_json(cfg.index_path, document, replace=existed)
    return indexed_path


def cmd_catalog(args: argparse.Namespace) -> int:
    try:
        cfg = get_config()
        if args.action == "add":
            path = add_to_catalog(cfg, args.name, args.path, args.category, args.description, args.tag)
            print(f"已登记 {args.name}: {path}（未扫描、未签发）")
        else:
            document = read_catalog(cfg.index_path)
            if args.json_output:
                print(json.dumps(document, ensure_ascii=False))
            elif not document["skills"]:
                print("索引为空")
            else:
                for entry in document["skills"]:
                    print(f"{entry['name']}: {entry['path']}")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"目录操作失败：{exc}")
        return 1
    return 0
