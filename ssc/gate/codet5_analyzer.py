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


def enrich_functions(functions, code_map):
    """Enrich function descriptions with semantic analysis.

    Args:
        functions: List of function dicts from function_extractor
        code_map: Dict mapping function name to source code

    Returns:
        (enriched_functions, stats_dict)
    """
    if not _try_load_model():
        return functions, {"error": "Model not available"}

    stats = {"enriched": 0, "skipped": 0}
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
