"""Run with python -I in a clean environment after pip installing the wheel."""

import json
import os
import subprocess
import sys
import sysconfig
from importlib.metadata import distribution
from pathlib import Path
from tempfile import TemporaryDirectory

import ssc

source = Path(__file__).resolve().parents[1] / "ssc"
installed = Path(ssc.__file__).resolve().parent
dist = distribution("skill-security-center")
if installed == source or installed != dist.locate_file("ssc").resolve():
    raise SystemExit("Expected an installed wheel, not a source checkout")

patterns = ("**/*.py", "gate/data/*.json", "gate/references/*.md", "gate/references/*.sha256")
for pattern in patterns:
    files = list(source.glob(pattern))
    if not files:
        raise SystemExit(f"No reference files matching {pattern}")
    for src in files:
        rel = src.relative_to(source)
        if (installed / rel).read_bytes() != src.read_bytes():
            raise SystemExit(f"Installed file differs: {rel}")
    print(f"{pattern}: {len(files)} files verified")

launcher = Path(sysconfig.get_path("scripts")) / ("ssc.exe" if os.name == "nt" else "ssc")
with TemporaryDirectory() as directory:
    base = Path(directory)
    skills = base / "skills"
    work = base / "empty"
    work.mkdir()
    env = {**os.environ, "PYTHONUTF8": "1", "SSC_DATA_DIR": str(base / "data"), "SSC_SKILLS_DIR": str(skills)}
    env.pop("PYTHONPATH", None)
    for command in ([launcher, "--help"], [sys.executable, "-I", "-m", "ssc", "--help"]):
        subprocess.run(command, cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, timeout=30)

    # Exercise doctor in an empty working directory, never on the checkout.
    first_run = subprocess.run(
        [launcher, "doctor"], cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", timeout=90
    )
    if first_run.returncode != 1 or "❌ .index.json" not in first_run.stdout:
        raise SystemExit("Expected doctor to report a missing skill index")
    skills.mkdir()
    (skills / ".index.json").write_text(json.dumps({"skills": []}), encoding="utf-8")
    subprocess.run([launcher, "doctor"], cwd=work, env=env, check=True, timeout=90)
print(f"Installed SSC {dist.version}: entry points and empty-index diagnostics passed")
