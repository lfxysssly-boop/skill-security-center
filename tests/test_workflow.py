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


def test_register_existing_directory_on_a_fresh_install(tmp_path):
    app = LocalSSC(tmp_path)
    folder = app.skills / "collection" / "paper-template"
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text("# Paper notes\n", encoding="utf-8")
    (folder / "helper.py").write_text("section = 'summary'\n", encoding="utf-8")

    app.run(
        "catalog",
        "add",
        "paper-notes",
        "collection/paper-template",
        "--description",
        "Summarize papers",
        "--tag",
        "papers",
        console=True,
    )
    listing = json.loads(app.run("catalog", "list", "--json"))
    assert listing["skills"][0]["path"] == "collection/paper-template/SKILL.md"
    assert listing["skills"][0]["description"] == "Summarize papers"
    assert listing["skills"][0]["tags"] == ["papers"]
    assert not (app.data / "ssc.db").exists()
    assert not (app.data / "keys").exists()
    report = json.loads(app.run("scan", "--skill", "paper-notes", "--json"))
    assert report["status"] == "passed" and report["files_scanned"] == 1


def test_catalog_add_preserves_existing_index_and_refuses_duplicate(catalog):
    path = catalog.skills / ".index.json"
    previous = json.loads(path.read_text(encoding="utf-8"))
    previous["index_owner"] = "sample-importer"
    previous["skills"][0]["extra_metadata"] = {"language": "example"}
    path.write_text(json.dumps(previous), encoding="utf-8")
    archive = catalog.skills / "archive"
    archive.mkdir()
    (archive / "SKILL.md").write_text("# Example archive\n", encoding="utf-8")

    catalog.run("catalog", "add", "archived-notes", "archive")
    current = json.loads(path.read_text(encoding="utf-8"))
    assert current["index_owner"] == previous["index_owner"]
    assert current["skills"][:2] == previous["skills"]
    original = path.read_bytes()
    catalog.run("catalog", "add", "READING-NOTES", "archive", expected=1)
    catalog.run("catalog", "add", "unfinished-notes", "absent", expected=1)
    assert path.read_bytes() == original


def test_local_identity_requires_manual_review_and_a_covered_scan(catalog):
    catalog.run("identity", "issue", "reading-notes", expected=1)
    assert not (catalog.data / "keys").exists()
    folder = catalog.skills / "collection" / "garden-v1"
    (folder / "helper.py").unlink()
    (folder / "settings.toml").unlink()
    catalog.run("identity", "issue", "garden-notes", "--reviewed", expected=1)
    assert not (catalog.data / "keys").exists()
    assert not (catalog.data / "registry" / "garden-notes.json").exists()

    catalog.run("identity", "issue", "reading-notes", "--reviewed")
    card = catalog.data / "registry" / "reading-notes.json"
    public = catalog.data / "keys" / "ecdsa_public.key"
    private = catalog.data / "keys" / "ecdsa_private.key"
    assert public.is_file() and private.is_file()
    if os.name != "nt":
        assert private.stat().st_mode & 0o077 == 0
    before = card.read_bytes()
    assert "签名有效" in catalog.run("verify", "reading-notes")
    catalog.run("identity", "issue", "reading-notes", "--reviewed", expected=1, console=True)
    assert before == card.read_bytes()

    # A routine file rename is a different snapshot even when bytes are unchanged.
    folder = catalog.skills / "collection" / "reading-v1"
    (folder / "helper.py").rename(folder / "helper_notes.py")
    catalog.run("verify", "reading-notes", expected=1)
    keys_before = public.read_bytes(), private.read_bytes()
    catalog.run("identity", "issue", "reading-notes", "--reviewed", "--replace")
    assert before != card.read_bytes()
    assert (public.read_bytes(), private.read_bytes()) == keys_before
    assert "签名有效" in catalog.run("verify", "reading-notes", console=True)


def test_identity_does_not_reset_an_incomplete_existing_keypair(catalog):
    keys = catalog.data / "keys"
    keys.mkdir(parents=True)
    existing = keys / "ecdsa_public.key"
    existing.write_text("existing-key-record\n", encoding="ascii")
    catalog.run("identity", "issue", "reading-notes", "--reviewed", expected=1)
    assert existing.read_text(encoding="ascii") == "existing-key-record\n"
    assert not (keys / "ecdsa_private.key").exists()
    assert not (catalog.data / "registry" / "reading-notes.json").exists()


def test_whitelist_is_read_only_when_listing_and_never_changes_scan(catalog):
    assert "无白名单" in catalog.run("whitelist", "list", "reading-notes")
    assert not (catalog.data / "keys").exists()
    catalog.run("identity", "issue", "reading-notes", "--reviewed")
    initial = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json"))
    catalog.run("whitelist", "add", "reading-notes", "--rule", "review-note")
    assert "review-note" in catalog.run("whitelist", "list", "reading-notes")
    result = json.loads(catalog.run("scan", "--skill", "reading-notes", "--json", "--force"))
    for field in ("status", "total_issues", "files_scanned", "layers_used"):
        assert result[field] == initial[field]
    assert "签名有效" in catalog.run("verify", "reading-notes")
    catalog.run("whitelist", "remove", "reading-notes", "--rule", "review-note")
    assert "无白名单" in catalog.run("whitelist", "list", "reading-notes")


def test_watch_distinguishes_missing_empty_and_cached_cycles(tmp_path):
    app = LocalSSC(tmp_path)
    missing = json.loads(app.run("watch", "--once", "--json", expected=1))
    assert missing["state"] == "missing" and missing["scanned"] == 0
    app.index([])
    empty = json.loads(app.run("watch", "--once", "--json", expected=1))
    assert empty["state"] == "empty" and empty["scanned"] == 0
    report = json.loads(app.run("status", "--json"))
    assert report["catalog_state"] == "empty" and report["latest_watch"]["state"] == "empty"


def test_watch_records_changed_skills_but_never_counts_cache_as_fresh(catalog):
    first = json.loads(catalog.run("watch", "--once", "--json", console=True))
    assert (first["state"], first["scanned"], first["cached"]) == ("completed", 2, 0)
    second = json.loads(catalog.run("watch", "--once", "--json"))
    assert (second["state"], second["scanned"], second["cached"]) == ("unchanged", 0, 2)

    (catalog.skills / "collection" / "garden-v1" / "settings.toml").write_text(
        'label = "revised garden notes"\n', encoding="utf-8"
    )
    third = json.loads(catalog.run("watch", "--once", "--json"))
    assert (third["state"], third["scanned"], third["cached"]) == ("completed", 1, 1)
    report = json.loads(catalog.run("status", "--json"))
    assert report["latest_watch"] == third
    assert report["scan_history"] == 3


def test_watch_issue_survives_restart_and_can_be_acknowledged(catalog):
    with catalog.web() as request:
        assert json.loads(request("/api/alerts")[1])["alerts"] == []
        catalog.index([{"name": "moved-notes", "category": "notes", "path": "absent/SKILL.md"}])
        problem = json.loads(catalog.run("watch", "--once", "--json", expected=1))
        assert problem["state"] == "incomplete" and problem["errors"] == 1
        assert problem["scanned"] == 0
        response = json.loads(request("/api/alerts")[1])
        assert response["stats"]["unacknowledged"] == 1 and len(response["alerts"]) == 1
        assert "incomplete" in response["alerts"][0]["message"].lower()
        content_type, body = request("/api/alerts/stream")
        assert content_type == "text/event-stream"
        snapshot = json.loads(next(line[6:] for line in body.splitlines() if line.startswith("data: ")))
        assert snapshot["type"] == "snapshot" and snapshot["unack"] == 1
        with pytest.raises(HTTPError) as rejected:
            request("/api/alerts/ack-all")
        with rejected.value as response:
            assert response.code == 405
        assert json.loads(request("/api/alerts/ack-all", method="POST")[1])["acknowledged"] == 1
    with catalog.web() as request:
        response = json.loads(request("/api/alerts")[1])
        assert response["stats"]["total"] == 1 and response["stats"]["unacknowledged"] == 0
        assert response["alerts"][0]["acknowledged"] is True
        assert json.loads(request("/api/status")[1])["latest_watch"]["state"] == "incomplete"


def test_layer_listing_distinguishes_availability_from_active_scan_path(catalog):
    layers = {layer["name"]: layer for layer in json.loads(catalog.run("scan", "--layers", "--json"))}
    assert layers["regex"]["available"] and layers["regex"]["integrated"]
    assert layers["bandit"]["integrated"] and layers["tree_sitter"]["integrated"]
    assert not layers["codet5"]["integrated"]
    assert not layers["binary"]["integrated"] and not layers["supply_chain"]["integrated"]


def test_issue_multiple_web_tokens_and_explicit_revocation(catalog):
    pattern = r"^🔑 新 Token: ([A-Za-z0-9_-]+)$"
    first = re.search(pattern, catalog.run("web", "--issue-token"), re.MULTILINE).group(1)
    second = re.search(pattern, catalog.run("web", "--regenerate-token"), re.MULTILINE).group(1)
    assert first != second
    listing = catalog.run("web", "--list-tokens")
    assert "2 个" in listing and first not in listing and second not in listing
    catalog.run("web", "--revoke-token", first)
    assert "1 个" in catalog.run("web", "--list-tokens")
    catalog.run("web", "--revoke-all")
    assert "无 Token" in catalog.run("web", "--list-tokens")


def test_bandit_adapter_preserves_documented_issue_fields(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ssc.gate import bandit_scanner

    source = tmp_path / "notes.py"
    source.write_text("label = 'ordinary notes'\n", encoding="utf-8")

    class PlaceholderIssue:
        def as_dict(self, *, with_code):
            assert with_code is False
            return {
                "filename": str(source),
                "line_number": 1,
                "test_id": "B000",
                "test_name": "example_review_message",
                "issue_severity": "LOW",
                "issue_confidence": "HIGH",
                "issue_text": "Synthetic metadata only",
            }

    class PublicManager:
        def __init__(self, config, agg_type):
            assert agg_type == "file"

        def discover_files(self, paths, recursive):
            assert paths == [str(source)]

        def run_tests(self):
            pass

        def get_skipped(self):
            return []

        def get_issue_list(self):
            return [PlaceholderIssue()]

    monkeypatch.setattr(bandit_scanner, "BANDIT_AVAILABLE", True)
    monkeypatch.setattr(bandit_scanner, "bandit_manager", SimpleNamespace(BanditManager=PublicManager), raising=False)
    monkeypatch.setattr(bandit_scanner, "bandit_config", SimpleNamespace(BanditConfig=object), raising=False)
    report = bandit_scanner.scan_with_bandit(tmp_path)
    assert report["files_scanned"] == 1 and report["errors"] == []
    assert [(r["file"], r["line"], r["rule"], r["description"]) for r in report["findings"]] == [
        ("notes.py", 1, "B000", "Synthetic metadata only")
    ]
    assert report["low"] == 1 and report["high"] == 0

    monkeypatch.setattr(PublicManager, "get_skipped", lambda _self: [(str(source), "synthetic unreadable file")])
    incomplete = bandit_scanner.scan_with_bandit(tmp_path)
    assert incomplete["files_scanned"] == 0 and len(incomplete["errors"]) == 1


def test_optional_layers_only_count_processed_files(tmp_path, monkeypatch):
    from ssc.gate import security_scan

    (tmp_path / "notes.toml").write_text('label = "ordinary notes"\n', encoding="utf-8")

    def no_files(_root):
        return {"available": True, "files_scanned": 0, "findings": [], "errors": []}

    monkeypatch.setattr(security_scan, "_get_bandit", lambda: no_files)
    monkeypatch.setattr(security_scan, "_get_tree_sitter", lambda: no_files)
    report = security_scan.scan_skill_dir(tmp_path)
    assert report["layers_used"] == ["regex"]
    assert report["layer_files"] == {"regex": 1} and report["layer_errors"] == {}
