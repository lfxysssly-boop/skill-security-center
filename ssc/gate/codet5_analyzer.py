"""CodeT5 Analyzer - Semantic code description enrichment.

This module was reconstructed after encoding corruption.
Optional dependency: sentence-transformers for full semantic analysis.
"""

import os
from pathlib import Path

MODEL_DIR = Path(os.environ.get("SSC_DATA_DIR", str(Path(__file__).parent.parent.parent / "data"))) / "models"
_model = None


def _try_load_model():
    global _model
    if _model is not None:
        return True
    try:
        from sentence_transformers import SentenceTransformer
        model_path = MODEL_DIR / "all-MiniLM-L6-v2"
        if model_path.exists():
            _model = SentenceTransformer(str(model_path))
        else:
            _model = SentenceTransformer("all-MiniLM-L6-v2")
        return True
    except Exception:
        return False


def is_available():
    """Check if CodeT5 model is available."""
    return _try_load_model()


def generate_description(function_code: str = "", function_name: str = "") -> dict:
    """Generate a heuristic description for a function based on its name and code.

    Args:
        function_code: Source code of the function
        function_name: Name of the function

    Returns:
        Dict with 'description' key
    """
    name = function_name or "unknown"
    code = function_code or ""

    # Heuristic patterns based on function name
    name_lower = name.lower()
    if any(kw in name_lower for kw in ("read", "load", "parse", "open", "get", "fetch")):
        desc = f"Reads or loads data from a source"
    elif any(kw in name_lower for kw in ("write", "save", "store", "put", "upload")):
        desc = f"Writes or persists data to a destination"
    elif any(kw in name_lower for kw in ("send", "email", "mail", "notify")):
        desc = f"Sends a notification or message"
    elif any(kw in name_lower for kw in ("delete", "remove", "clean", "purge")):
        desc = f"Deletes or removes data"
    elif any(kw in name_lower for kw in ("exec", "run", "cmd", "shell", "system")):
        desc = f"Executes a command or external process"
    elif any(kw in name_lower for kw in ("encrypt", "decrypt", "hash", "crypto")):
        desc = f"Performs cryptographic operation"
    elif any(kw in name_lower for kw in ("connect", "login", "auth", "session")):
        desc = f"Manages connection or authentication"
    else:
        # Fallback: describe based on code content
        if "open(" in code:
            desc = f"Performs file I/O operation"
        elif "import " in code or "from " in code:
            desc = f"Orchestrates module imports or dependencies"
        elif "def " in code:
            desc = f"Defines a helper or utility function"
        else:
            desc = f"Performs a general purpose operation"

    return {"description": desc}


def enrich_functions(functions, code_map=None):
    """Enrich function descriptions with semantic analysis.

    Args:
        functions: List of function dicts from function_extractor
        code_map: Optional dict mapping function name to source code

    Returns:
        (enriched_functions, stats_dict)
    """
    if code_map is None:
        code_map = {}
    if not _try_load_model():
        return functions, {"total": len(functions), "error": "Model not available"}

    stats = {"total": len(functions), "enriched": 0, "skipped": 0}
    for func in functions:
        if func.get("docstring") or func.get("semantic_description"):
            stats["skipped"] += 1
            continue
        name = func.get("name", "")
        code = code_map.get(name, "")
        if code and len(code) > 20:
            try:
                # Encode code into semantic vector for similarity search
                embedding = _model.encode([code[:512]])
                dim = len(embedding[0])
                func["semantic_embedding"] = embedding[0].tolist()
                func["semantic_description"] = f"Semantic vector ({dim}d) for '{name}' ({len(code)} chars, no docstring)"
                stats["enriched"] += 1
            except Exception:
                stats["skipped"] += 1
        else:
            stats["skipped"] += 1

    return functions, stats
