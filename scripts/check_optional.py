"""Exercise the optional dependencies and integrated static scanner on ordinary source files."""

import importlib
import logging
import os
from contextlib import ExitStack
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tree_sitter_languages import get_parser

for module in ("bandit", "magic", "wasmtime", "yara"):
    importlib.import_module(module)

# Importing both packages succeeds even with incompatible constructor APIs.
print("tree-sitter", version("tree-sitter"), "tree-sitter-languages", version("tree-sitter-languages"))
root = get_parser("python").parse(b"x = 1").root_node
if root.has_error or root.type != "module" or not root.named_child_count:
    raise SystemExit("Could not parse a Python assignment")
print("Optional modules imported; Python parser ready.")


with TemporaryDirectory(prefix="ssc-optional-") as temporary, ExitStack() as cleanup:
    # Close SSC log handles before deleting the disposable workspace, including on Windows.
    cleanup.callback(logging.shutdown)
    base = Path(temporary)
    os.environ["SSC_DATA_DIR"] = str(base / "data")
    fixture = base / "notes"
    fixture.mkdir()
    # Only ordinary, inert text files; SSC analyzes the source and never executes it.
    cases = {
        "notes.py": "read_notes(brief=True)\n",
        "notes.sh": "echo ordinary notes | cat\n",
        "notes.js": 'const item = <div title="ordinary" />;\n',
        "notes.ts": "const value = 1 as number;\n",
        "notes.tsx": 'const item = <div title="ordinary" />;\n',
        "settings.toml": 'label = "ordinary notes"\n',
    }
    for filename, source in cases.items():
        (fixture / filename).write_text(source, encoding="utf-8")

    from ssc.gate.security_scan import scan_skill_dir

    report = scan_skill_dir(fixture)
    # TSX is parsed by the tree-sitter component, not the core regex path.
    expected = {"regex": len(cases) - 1, "bandit": 1, "tree_sitter": 5}
    if report["layer_files"] != expected or report["layer_errors"] or report["total"]:
        raise SystemExit(f"Unexpected coverage or result for ordinary inputs: {report}")
    print("SSC scanned ordinary inputs; files per layer:", report["layer_files"])

    # Prove predicate match and rejection without any security test payload.
    from ssc.gate import tree_sitter_scanner

    ordinary_rule = (
        "python",
        "sample_note",
        '((call function: (identifier) @function) (#eq? @function "read_notes"))',
        "low",
        "ordinary documentation fixture",
    )
    (fixture / "notes.py").write_text("read_notes()\nlist_notes()\n", encoding="utf-8")
    with patch.object(tree_sitter_scanner, "SECURITY_RULES", [ordinary_rule]):
        sample = tree_sitter_scanner.scan_with_tree_sitter(fixture)
    markers = [(hit["rule"], hit["line"]) for hit in sample["findings"]]
    if markers != [("sample_note", 1)] or sample["errors"]:
        raise SystemExit("Optional parser did not preserve a benign query predicate")
    print("Ordinary query predicate: one expected marker, one non-match.")
