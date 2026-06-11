from pathlib import Path

def _levenshtein_distance(s1, s2):
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]

# === Typosquat detection ===

TYPOSQUAT_PAIRS = {
    "requests": ["reqeusts", "requesst", "requestss", "requets"],
    "flask": ["flaask", "flassk"],
    "numpy": ["numpi", "nunpy"],
    "pandas": ["pandaas", "pands"],
    "django": ["dajngo", "djando"],
    "beautifulsoup4": ["beautifulsoup", "beutifulsoup"],
    "urllib3": ["urrlib3", "urlib3"],
    "express": ["expres"],
}

KNOWN_MALICIOUS_PYPI = {
    "reqeusts", "requests3", "colourama", "python-dateutill",
    "jeIlyfish", "python3-dateutil", "magnesium",
}

KNOWN_MALICIOUS_NPM = {
    "event-stream", "flatmap-stream", "maildev",
    "getcookies", "crossenv",
}


def check_typosquatting(dependencies):
    """Check dependency list for typosquatting attacks.

    Args:
        dependencies: List of dependency dicts with at least 'name' key

    Returns:
        List of finding dicts with typosquat details
    """
    findings = []
    dep_names = {d.get("name", "").lower() for d in dependencies}

    for dep in dependencies:
        name = dep.get("name", "")
        if not name:
            continue

        # Check known malicious packages
        if name in KNOWN_MALICIOUS_PYPI or name in KNOWN_MALICIOUS_NPM:
            findings.append({
                "type": "known_malicious",
                "name": name,
                "severity": "critical",
                "message": f"Known malicious package: {name}",
            })
            continue

        # Check typosquat pairs
        for correct, typos in TYPOSQUAT_PAIRS.items():
            if name.lower() in typos:
                findings.append({
                    "type": "typosquat",
                    "name": name,
                    "severity": "high",
                    "message": f"Possible typosquat of '{correct}': {name}",
                    "likely_correct": correct,
                    "distance": _levenshtein_distance(name.lower(), correct),
                })
                break

        # Check edit distance against popular packages
        for correct in TYPOSQUAT_PAIRS:
            dist = _levenshtein_distance(name.lower(), correct)
            if 0 < dist <= 2 and name.lower() != correct:
                    findings.append({
                        "type": "typosquat_edit_distance",
                        "name": name,
                        "severity": "medium",
                        "message": f"Possible typosquat of '{correct}' (edit distance {dist}): {name}",
                        "likely_correct": correct,
                        "distance": dist,
                    })

    return findings


def check_supply_chain(skill_dir):
    """Run full supply chain check on a skill directory.

    Args:
        skill_dir: Path to skill directory

    Returns:
        Dict with check results
    """
    from pathlib import Path
    skill_dir = Path(skill_dir)

    dependencies = []
    findings = []

    # Parse requirements.txt
    req_file = skill_dir / "requirements.txt"
    if req_file.exists():
        for line in req_file.read_text("utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                # Parse package name
                name = line.split("==")[0].split(">=")[0].split("<=")[0].split("~=")[0].strip()
                if name:
                    dependencies.append({"name": name, "source": "requirements.txt"})

    # Parse package.json
    pkg_file = skill_dir / "package.json"
    if pkg_file.exists():
        try:
            import json
            pkg = json.loads(pkg_file.read_text("utf-8"))
            for dep_name in pkg.get("dependencies", {}):
                dependencies.append({"name": dep_name, "source": "package.json"})
            for dep_name in pkg.get("devDependencies", {}):
                dependencies.append({"name": dep_name, "source": "package.json"})
        except Exception:
            pass

    # Run typosquat check
    typosquat_findings = check_typosquatting(dependencies)
    findings.extend(typosquat_findings)

    return {
        "dependencies": dependencies,
        "findings": findings,
        "total_deps": len(dependencies),
        "critical": sum(1 for f in findings if f.get("severity") == "critical"),
        "high": sum(1 for f in findings if f.get("severity") == "high"),
    }


def format_supply_chain_report(result, skill_name=""):
    """Format supply chain check results."""
    lines = [f"Supply chain check: {skill_name}", "-" * 40]
    lines.append(f"Dependencies: {result['total_deps']}")
    lines.append(f"Findings: {len(result['findings'])}")
    if result["findings"]:
        for f in result["findings"]:
            lines.append(f"  [{f['severity']}] {f['message']}")
    return "\n".join(lines)

# === Popular packages cache ===

_popular_packages = None

def _get_popular_packages(ecosystem="pypi"):
    """Get list of popular package names for comparison.

    Args:
        ecosystem: "pypi" or "npm"

    Returns:
        Set of popular package names
    """
    global _popular_packages
    if _popular_packages is not None:
        return _popular_packages

    _popular_packages = set()
    # Try loading from data file
    data_file = Path(__file__).parent / "data" / "popular_packages.json"
    if data_file.exists():
        try:
            import json
            _popular_packages = set(json.loads(data_file.read_text("utf-8")))
        except Exception:
            pass

    # Fallback: built-in list
    if not _popular_packages:
        _popular_packages = {
            "requests", "flask", "django", "numpy", "pandas", "scipy",
            "matplotlib", "pillow", "sqlalchemy", "celery", "redis",
            "boto3", "azure-identity", "google-cloud-storage",
            "tensorflow", "torch", "scikit-learn", "beautifulsoup4",
            "selenium", "pytest", "black", "ruff", "mypy",
        }

    return _popular_packages


def check_malicious(package_name, ecosystem="pypi"):
    """Check if a package name is known malicious.

    Args:
        package_name: Package name to check
        ecosystem: "pypi" or "npm"

    Returns:
        Dict with check result
    """
    name = package_name.strip()
    if not name:
        return {"malicious": False}

    if ecosystem == "pypi" and name in KNOWN_MALICIOUS_PYPI:
        return {"malicious": True, "package": name, "reason": "Known malicious PyPI package"}
    if ecosystem == "npm" and name in KNOWN_MALICIOUS_NPM:
        return {"malicious": True, "package": name, "reason": "Known malicious npm package"}

    return {"malicious": False}
