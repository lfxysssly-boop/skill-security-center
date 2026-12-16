"""Cooperative locks and complete-file writes for SSC's local records."""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def lock_record(path: Path):
    """Exclude other SSC writers without removing their locks."""
    lock = path.with_name(f".{path.name.lstrip('.')}.ssc-lock")
    try:
        with lock.open("xb"):
            pass
    except FileExistsError as exc:
        raise ValueError(f"Another operation holds {lock.name}; retry after it finishes") from exc
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


def write_bytes(path: Path, data: bytes, *, replace: bool) -> None:
    """Publish a complete private temporary file, closing it before work on Windows."""
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as temporary:
        pending = Path(temporary.name)
        try:
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())
        except BaseException:
            temporary.close()
            pending.unlink(missing_ok=True)
            raise
    try:
        if replace:
            os.replace(pending, path)
        else:
            # A hard link publishes the completed bytes without clobbering an existing name.
            os.link(pending, path)
    finally:
        pending.unlink(missing_ok=True)


def write_json(path: Path, data: dict, *, replace: bool) -> None:
    write_bytes(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), replace=replace)
