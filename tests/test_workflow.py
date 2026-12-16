"""Product acceptance against two ordinary synthetic skills and a disposable SQLite database."""

from __future__ import annotations

import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import sysconfig
import time
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import pytest


class LocalSSC:
    def __init__(self, root: Path):
        self.root = root
        self.cwd = root / "operator"
        self.cwd.mkdir()
        self.skills = root / "skills"
        self.data = root / "data"
        self.env = {
            **os.environ,
            "SSC_DATA_DIR": str(self.data),
            "SSC_SKILLS_DIR": str(self.skills),
            "SSC_WEB_HOST": "127.0.0.1",
        }
        self.env.pop("PYTHONPATH", None)
        # Smoke the default platform encoding, independent of the test job environment.
        self.env.pop("PYTHONUTF8", None)
        self.launcher = Path(sysconfig.get_path("scripts")) / ("ssc.exe" if os.name == "nt" else "ssc")
        self.commands = [sys.executable, "-m", "ssc"]

    def run(self, *args, expected=0, console=False):
        proc = subprocess.run(
            [self.launcher, *args] if console else [*self.commands, *args],
            cwd=self.cwd,
            env=self.env,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=30,
        )
        assert proc.returncode == expected, (args, proc.returncode, proc.stderr[-1200:])
        return proc.stdout

    def index(self, rows):
        self.skills.mkdir(exist_ok=True)
        (self.skills / ".index.json").write_text(json.dumps({"skills": rows}), encoding="utf-8")

    def rows(self, statement):
        with closing(sqlite3.connect(self.data / "ssc.db")) as conn:
            return conn.execute(statement).fetchall()

    @contextmanager
    def web(self):
        output = self.run("web", "--regenerate-token")
        match = re.search(r"^🔑 新 Token: ([A-Za-z0-9_-]+)$", output, re.MULTILINE)
        if not match:
            pytest.fail("Could not read newly issued disposable local token")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        with subprocess.Popen(
            [*self.commands, "web", "--port", str(port)],
            cwd=self.cwd,
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as server:
            opener = build_opener(ProxyHandler({}))

            def request(path, *, method="GET", authenticated=True):
                headers = {"Authorization": f"Bearer {match.group(1)}"} if authenticated else {}
                with opener.open(
                    Request(f"http://127.0.0.1:{port}{path}", method=method, headers=headers), timeout=3
                ) as response:
                    payload = response.read().decode("utf-8")
                    if match.group(1) in payload:
                        pytest.fail("Response contained the disposable credential")
                    return response.headers.get_content_type(), payload

            try:
                until = time.monotonic() + 12
                while time.monotonic() < until:
                    assert server.poll() is None, "Local web process exited during startup"
                    try:
                        assert json.loads(request("/health", authenticated=False)[1])["status"] == "ok"
                        break
                    except URLError:
                        time.sleep(0.05)
                else:
                    pytest.fail("Loopback health endpoint did not become ready")
                yield request
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


@pytest.fixture
def catalog(tmp_path):
    workspace = tmp_path / "本地 catalog"
    workspace.mkdir()
    app = LocalSSC(workspace)
    entries = []
    for subject in ("reading", "garden"):
        # The index is the entry point; directory names need not match registered names.
        directory = app.skills / "collection" / f"{subject}-v1"
        directory.mkdir(parents=True)
        description = f"Use when you need to create {subject} notes and organize {subject} records."
        (directory / "SKILL.md").write_text(
            f"# {subject.title()} notes\n\n## When to use\n{description}\n\n## Steps\n1. Summarize.\n",
            encoding="utf-8",
        )
        (directory / "helper.py").write_text("label = 'ordinary notes'\n", encoding="utf-8")
        (directory / "settings.toml").write_text('label = "ordinary notes"\n', encoding="utf-8")
        relative = (directory / "SKILL.md").relative_to(app.skills).as_posix()
        if subject == "garden":
            relative = relative.replace("/", "\\")  # Accept an index exported on Windows.
        entries.append(
            {
                "name": f"{subject}-notes",
                "category": subject,
                "path": relative,
                "description": description,
                "tags": [subject],
                "use_count": 3,
            }
        )
    app.index(entries)
    return app


def test_single_scan_uses_registered_path_and_cache(catalog):
    first = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json", console=True))
    assert (first["skill"], first["status"], first["files_scanned"], first["total_issues"]) == (
        "reading-notes",
        "passed",
        2,
        0,
    )
    assert "regex" in first["layers_used"]
    repeat = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json"))
    assert (repeat["source"], repeat["files_scanned"]) == ("cache", 2)
    assert catalog.rows("SELECT skill_name, status FROM scan_history") == [("reading-notes", "passed")]

    (catalog.skills / "collection/reading-v1/settings.toml").write_text('label = "updated notes"\n', encoding="utf-8")
    fresh = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json"))
    assert fresh["source"] != "cache"
    assert catalog.rows("SELECT COUNT(*) FROM scan_history") == [(2,)]


def test_all_scans_two_skills_and_persists_results(catalog):
    batch = json.loads(catalog.run("scan", "--all", "--json"))
    assert {r["skill"]: (r["status"], r["files_scanned"]) for r in batch["results"]} == {
        "reading-notes": ("passed", 2),
        "garden-notes": ("passed", 2),
    }
    assert catalog.rows("SELECT skill_name, status FROM scan_history ORDER BY skill_name") == [
        ("garden-notes", "passed"),
        ("reading-notes", "passed"),
    ]
    quality = json.loads(catalog.run("quality", "--json", console=True))
    assert quality["total"] == 2
    assert sum(quality["distribution"].values()) == 2
    assert {s["name"] for s in quality["bottom"]} == {"reading-notes", "garden-notes"}
    for _ in range(3):
        catalog.run("feedback", "reading-notes", "relevant", "--query", "reading notes")
    route = json.loads(catalog.run("route", "reading notes", "--json"))["results"][0]
    assert route["name"] == "reading-notes" and route["boost_reason"]
    status = catalog.run("status")
    assert "Skills: 2" in status and "扫描历史: 2" in status


def test_batch_does_not_report_success_for_empty_or_missing_files(catalog):
    catalog.index([])
    blank = json.loads(catalog.run("scan", "--all", "--json", expected=1))
    assert blank["results"] == []
    catalog.index([{"name": "old-notes", "category": "notes", "path": "archived/SKILL.md"}])
    stale = json.loads(catalog.run("scan", "--all", "--json", expected=1))
    assert [(r["skill"], r["status"]) for r in stale["results"]] == [("old-notes", "error")]


def test_document_only_skill_is_not_reported_as_scanned(catalog):
    folder = catalog.skills / "collection/reading-v1"
    (folder / "helper.py").unlink()
    (folder / "settings.toml").unlink()
    report = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json", expected=1))
    assert report["files_scanned"] == 0 and report["status"] == "skipped"


def test_gate_batch_contract_does_not_use_current_directory(catalog):
    # Exercise redirected stdout on a narrow code page even on Linux CI.
    # JSON must preserve the actual catalog path, including its non-ASCII component.
    env = {**catalog.env, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, "-m", "ssc.gate.security_scan", "--audit-all", "--json"],
        cwd=catalog.cwd,
        env=env,
        text=True,
        encoding="utf-8",
        errors="backslashreplace",
        capture_output=True,
        timeout=30,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    result = json.loads(proc.stdout)
    assert result["total_skills"] == 2
    assert {r["name"]: r["scan"]["files_scanned"] for r in result["results"]} == {
        "reading-notes": 2,
        "garden-notes": 2,
    }
    assert {Path(r["scan"]["skill_dir"]) for r in result["results"]} == {
        (catalog.skills / "collection" / folder).resolve() for folder in ("reading-v1", "garden-v1")
    }
    provider = subprocess.run(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; from ssc.scanner import EmbeddedProvider;"
            "provider=EmbeddedProvider(); r=provider.audit_all();"
            "assert {x.name:x.status.value for x in r}=={'reading-notes':'passed','garden-notes':'passed'};"
            "p=Path(r[0].scan['skill_dir']); single=provider.scan_path(p);"
            "assert single.status.value=='passed' and Path(single.scan['skill_dir'])==p",
        ],
        cwd=catalog.cwd,
        env=env,
        text=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=30,
        capture_output=True,
    )
    assert provider.returncode == 0, (provider.returncode, provider.stdout, provider.stderr)


def test_verify_requires_an_existing_trusted_current_identity(catalog):
    assert "无身份证" in catalog.run("verify", "reading-notes", expected=1)
    assert not (catalog.data / "keys").exists()
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import json; from ssc.config import get_config;"
            "from ssc.gate.identity_signer import IdentitySigner; from ssc.utils import hash_skill_dir;"
            "cfg=get_config(); signed=IdentitySigner().sign_card("
            "{'name':'reading-notes','hash':hash_skill_dir(cfg.skills_dir/'collection/reading-v1')});"
            "(cfg.data_dir/'registry').mkdir();"
            "(cfg.data_dir/'registry'/'reading-notes.json').write_text(json.dumps(signed), encoding='utf-8')",
        ],
        cwd=catalog.cwd,
        env=catalog.env,
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert "签名有效" in catalog.run("verify", "reading-notes")
    (catalog.skills / "collection/reading-v1/settings.toml").write_text(
        'label = "ordinary revision"\n', encoding="utf-8"
    )
    assert "哈希不一致" in catalog.run("verify", "reading-notes", expected=1)


def test_web_dashboard_and_scan_history_from_cli_and_web(catalog):
    catalog.run("scan", "--skill", "reading-notes")
    with catalog.web() as request:
        content_type, page = request("/", authenticated=False)
        assert content_type == "text/html"
        assert "<title>SSC Dashboard</title>" in page and 'id="token-input"' in page
        assert "reading-notes" not in page  # Fresh shell is static; API supplies data after sign-in.
        with pytest.raises(HTTPError) as denied:
            request("/api/skills", authenticated=False)
        with denied.value as response:
            assert response.code == 401
        skills = json.loads(request("/api/skills")[1])["skills"]
        assert {s["name"] for s in skills} == {"reading-notes", "garden-notes"}
        assert json.loads(request("/api/status")[1])["skills_count"] == 2
        quality = json.loads(request("/api/quality")[1])
        assert sum(quality["distribution"].values()) == 2

        for _ in range(3):
            query = urlencode({"name": "reading-notes", "verdict": "relevant", "query": "reading notes"})
            assert json.loads(request("/api/feedback?" + query, method="POST")[1])["ok"]
        routed = json.loads(request("/api/route?" + urlencode({"q": "reading notes"}))[1])["results"][0]
        assert routed["name"] == "reading-notes" and routed["boost_reason"]

        job = json.loads(request("/api/scan/garden-notes", method="POST")[1])
        until = time.monotonic() + 8
        while time.monotonic() < until:
            result = json.loads(request("/api/job/" + job["job_id"])[1])
            if result["state"] not in {"queued", "running"}:
                break
            time.sleep(0.05)
        else:
            pytest.fail("Synthetic scan job did not finish")
        assert result["scan"]["status"] == "passed" and result["scan"]["files_scanned"] == 2
        history = json.loads(request("/api/history")[1])["history"]
        assert {r["skill_name"]: r["status"] for r in history} == {
            "reading-notes": "passed",
            "garden-notes": "passed",
        }

    with catalog.web() as request:
        history = json.loads(request("/api/history")[1])["history"]
        assert {r["skill_name"] for r in history} == {"reading-notes", "garden-notes"}
