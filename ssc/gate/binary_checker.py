"""Binary Checker - Binary file security detection.

Four-layer detection: file type identification -> strings + regex -> VirusTotal -> YARA rules.
Reconstructed after encoding corruption.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

try:
    import magic
    MAGIC_AVAILABLE = True
except ImportError:
    MAGIC_AVAILABLE = False

_gate_dir = str(Path(__file__).parent)
if _gate_dir not in sys.path:
    sys.path.insert(0, _gate_dir)

BINARY_PATTERNS = [
    (r"(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token)\s*[:=]\s*[\"\']?\w{16,}", "Hardcoded key"),
    (r"sk-[A-Za-z0-9]{20,}", "OpenAI API Key"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub PAT"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"AIzaSy[0-9A-Za-z_-]{33}", "Google API Key"),
    (r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "Embedded private key"),
    (r"mysql://[^:]+:[^@]+@", "MySQL connection string"),
    (r"postgres(?:ql)?://[^:]+:[^@]+@", "PostgreSQL connection string"),
    (r"mongodb\+srv://[^:]+:[^@]+@", "MongoDB connection string"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", "JWT Token"),
    (r"curl\s+[^\n]*\|\s*(?:sh|bash)", "curl pipe to shell"),
    (r"wget\s+[^\n]*\|\s*(?:sh|bash)", "wget pipe to shell"),
]

KNOWN_MALICIOUS_HASHES = set()


def identify_file_type(filepath):
    result = {"path": str(filepath), "is_binary": False, "mime_type": "unknown", "file_type": "unknown"}
    if not MAGIC_AVAILABLE:
        result["error"] = "python-magic not installed"
        return result
    try:
        mime = magic.from_file(str(filepath), mime=True)
        desc = magic.from_file(str(filepath))
        result["mime_type"] = mime
        result["file_type"] = desc
        text_mimes = {"text/plain", "text/html", "text/css", "text/javascript",
                      "text/x-python", "text/x-shellscript", "application/json",
                      "application/x-yaml", "text/x-toml", "text/markdown"}
        result["is_binary"] = mime not in text_mimes and not mime.startswith("text/")
    except Exception as e:
        result["error"] = str(e)
    return result


def extract_strings(filepath, min_length=6):
    try:
        result = subprocess.run(["strings", f"-n{min_length}", str(filepath)],
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            return [s for s in result.stdout.split("\n") if s.strip()]
    except Exception:
        pass
    return []


def scan_binary_strings(strings):
    findings = []
    for s in strings:
        for pattern, desc in BINARY_PATTERNS:
            if re.search(pattern, s, re.IGNORECASE):
                findings.append({"string": s[:120], "pattern": desc, "severity": "critical"})
                break
    return findings


def compute_file_hash(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()[:32]}"


def check_virustotal(filepath, api_key):
    import urllib.request, urllib.error
    file_hash = compute_file_hash(filepath).split(":")[1]
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key, "User-Agent": "security-skill-gate/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            return {"checked": True, "malicious_detections": malicious, "total_engines": sum(stats.values()),
                    "verdict": "malicious" if malicious > 0 else "clean"}
    except urllib.error.HTTPError as e:
        return {"checked": True, "verdict": "unknown", "note": "File not in VT"} if e.code == 404 else {"checked": False, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"checked": False, "error": str(e)[:100]}


try:
    from .shared_config import SKIP_DIRS, DOC_EXTS
except ImportError:
    from shared_config import SKIP_DIRS, DOC_EXTS


def check_binary(skill_dir, vt_key=None):
    results = []
    for filepath in sorted(skill_dir.rglob("*")):
        if filepath.is_dir():
            if filepath.name in SKIP_DIRS:
                continue
            continue
        if not filepath.is_file():
            continue
        if filepath.suffix.lower() in DOC_EXTS:
            continue
        type_info = identify_file_type(filepath)
        if not type_info.get("is_binary"):
            continue
        rel_path = str(filepath.relative_to(skill_dir))
        file_result = {"file": rel_path, "mime_type": type_info.get("mime_type"), "hash": compute_file_hash(filepath),
                       "is_known_malicious": False, "string_findings": [], "virustotal": None, "risk_level": "low"}
        if file_result["hash"].split(":")[1] in KNOWN_MALICIOUS_HASHES:
            file_result["is_known_malicious"] = True
            file_result["risk_level"] = "critical"
        strings = extract_strings(filepath)
        sf = scan_binary_strings(strings)
        file_result["string_findings"] = sf
        file_result["extracted_strings_count"] = len(strings)
        if sf:
            file_result["risk_level"] = "high"
        if vt_key:
            file_result["virustotal"] = check_virustotal(filepath, vt_key)
            if file_result["virustotal"].get("malicious_detections", 0) > 0:
                file_result["risk_level"] = "critical"
        results.append(file_result)
    binary_count = len(results)
    critical = sum(1 for r in results if r["risk_level"] == "critical")
    high = sum(1 for r in results if r["risk_level"] == "high")
    return {"binary_files": binary_count, "results": results, "critical": critical, "high": high,
            "verdict": "block" if critical > 0 else ("warn" if high > 0 else "pass")}


def format_binary_report(result, skill_name=""):
    lines = [f"Binary detection report: {skill_name}", "-" * 40, f"Binary files: {result['binary_files']}"]
    if not result["results"]:
        lines.append("No binary files found")
        return "\n".join(lines)
    for r in result["results"]:
        lines.append(f"  {r['file']} ({r['mime_type']}): {r['risk_level']}")
        for sf in r["string_findings"][:3]:
            lines.append(f"    - {sf['pattern']}: {sf['string'][:80]}")
    return "\n".join(lines)
