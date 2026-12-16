"""Local review snapshots; never a permission to run or install a skill."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from ssc.config import Config, get_config
from ssc.gate.identity_signer import IdentitySigner
from ssc.loader import find_skill_by_name, init_db, load_index
from ssc.local_files import lock_record, write_json
from ssc.models import ScanStatus
from ssc.scanner import CachedScanner, EmbeddedProvider
from ssc.utils import hash_skill_dir, is_valid_skill_name, resolve_indexed_skill_dir

MANIFEST_KEY = "manifest_sha256"


def snapshot_digest(directory: Path, ignore: frozenset[str]) -> str:
    """Hash relative names and bytes for a reviewed, ordinary local directory."""
    records: list[tuple[str, str]] = []

    def fail(error: OSError) -> None:
        raise error

    for root, subdirs, files in os.walk(directory, onerror=fail):
        subdirs[:] = [name for name in subdirs if name not in ignore]
        for name in [*subdirs, *files]:
            path = Path(root) / name
            if path.is_symlink() or path.resolve() != path:
                raise ValueError("本机签发不覆盖链接文件或链接目录")
        for name in files:
            path = Path(root) / name
            if not path.is_file():
                raise ValueError("本机签发仅适用于普通文件")
            digest = hashlib.sha256()
            with path.open("rb") as file:
                while chunk := file.read(128 * 1024):
                    digest.update(chunk)
            records.append((path.relative_to(directory).as_posix(), digest.hexdigest()))
    payload = json.dumps(sorted(records), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _card_path(cfg: Config, name: str) -> Path:
    if not is_valid_skill_name(name) or Path(f"{name}.json").name != f"{name}.json":
        raise ValueError("非法技能名")
    registry = cfg.data_dir / "registry"
    if registry.is_symlink():
        raise ValueError("身份卡目录不得是链接")
    return registry / f"{name}.json"


def _trusted_card(cfg: Config, name: str, path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"无身份证: {name}")
    card = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(card, dict) or card.get("name") != name:
        raise ValueError("身份证与索引技能名称不一致")
    public = cfg.data_dir / "keys" / "ecdsa_public.key"
    if public.is_symlink() or not public.is_file():
        raise ValueError("缺少本地可信公钥")
    trusted = public.read_text(encoding="ascii").strip()
    valid, reason = IdentitySigner.verify_card(card, trusted_public_key=trusted)
    if not valid:
        raise ValueError(f"签名无效: {reason}")
    return card


def _registered_path(cfg: Config, name: str) -> tuple[str, Path]:
    skill = find_skill_by_name(load_index(), name)
    if not skill:
        raise ValueError(f"Skill 不存在: {name}")
    return skill.path, resolve_indexed_skill_dir(cfg.skills_dir, skill.path)


def verify_identity(cfg: Config, name: str) -> dict:
    card = _trusted_card(cfg, name, _card_path(cfg, name))
    _, directory = _registered_path(cfg, name)
    if hash_skill_dir(directory, cfg.hash_algo) != card.get("hash"):
        raise ValueError(f"{name}: 哈希不一致")
    if MANIFEST_KEY in card and snapshot_digest(directory, cfg.skip_dirs) != card[MANIFEST_KEY]:
        raise ValueError(f"{name}: 哈希不一致（路径或内容发生变化）")
    return card


def issue_identity(cfg: Config, name: str, *, replace: bool) -> None:
    path = _card_path(cfg, name)
    indexed_path, directory = _registered_path(cfg, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with lock_record(path):
        existed = path.exists() or path.is_symlink()
        if existed and not replace:
            raise ValueError("已有身份证；复核后需明确指定 --replace")
        if existed:
            _trusted_card(cfg, name, path)

        snapshot = snapshot_digest(directory, cfg.skip_dirs)
        legacy_hash = hash_skill_dir(directory, cfg.hash_algo)
        with closing(init_db()) as conn:
            provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)
            result = CachedScanner(provider, conn).scan(name, indexed_path, force=True)
        report = result.summary()
        if result.status != ScanStatus.PASSED or report["files_scanned"] < 1 or report["files_unreadable"]:
            raise ValueError(f"本次实际扫描未满足签发条件（{report['status']}），不可签发")
        if snapshot_digest(directory, cfg.skip_dirs) != snapshot:
            raise ValueError("扫描期间目录发生变化，请重新复核")
        signer = IdentitySigner(cfg.data_dir / "keys")
        card = signer.sign_card(
            {
                "name": name,
                "hash": legacy_hash,
                MANIFEST_KEY: snapshot,
                "scope": "local-review-snapshot",
                "scan": report,
            }
        )
        write_json(path, card, replace=existed)


def cmd_identity(args: argparse.Namespace) -> int:
    if not args.reviewed:
        print("先人工复核技能及报告，再明确传入 --reviewed；扫描不会自动签发")
        return 1
    try:
        issue_identity(get_config(), args.name, replace=args.replace)
    except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
        print(f"无法签发：{exc}")
        return 1
    print(f"已签发 {args.name} 的本机复核快照；不代表可以安装或执行")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        verify_identity(get_config(), args.name)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"❌ 无法验证技能身份证: {exc}")
        return 1
    print(f"✅ {args.name}: 哈希一致，签名有效")
    return 0


def cmd_whitelist(args: argparse.Namespace) -> int:
    """Manage signed annotations, not scan exclusions."""
    try:
        cfg = get_config()
        path = _card_path(cfg, args.name)
        if args.action == "list":
            if not path.exists():
                print(f"无白名单（复核备注）: {args.name}")
                return 0
            rules = verify_identity(cfg, args.name).get("whitelist", [])
            print("复核备注（不抑制扫描）: " + ", ".join(rules) if rules else f"无白名单（复核备注）: {args.name}")
            return 0
        if not args.rule or not is_valid_skill_name(args.rule):
            raise ValueError("需要有效的 --rule 备注标识")
        if not path.is_file():
            raise ValueError(f"无身份证: {args.name}")
        with lock_record(path):
            card = verify_identity(cfg, args.name)
            rules = set(card.get("whitelist", []))
            if args.action == "add":
                rules.add(args.rule)
            else:
                rules.discard(args.rule)
            card["whitelist"] = sorted(rules)
            signer = IdentitySigner(cfg.data_dir / "keys", create=False)
            write_json(path, signer.sign_card(card), replace=True)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"无法更新复核备注：{exc}")
        return 1
    print("已更新签名复核备注；扫描规则和发现不变")
    return 0
