"""Smoke-test the optional Python dependencies, not the scanner."""

import importlib
from importlib.metadata import version

from tree_sitter_languages import get_parser

for module in ("bandit", "magic", "wasmtime", "yara"):
    importlib.import_module(module)

# Importing both packages succeeds even with incompatible constructor APIs.
print("tree-sitter", version("tree-sitter"), "tree-sitter-languages", version("tree-sitter-languages"))
root = get_parser("python").parse(b"x = 1").root_node
if root.has_error or root.type != "module" or not root.named_child_count:
    raise SystemExit("Could not parse a Python assignment")
print("Optional modules imported; Python parser ready.")
