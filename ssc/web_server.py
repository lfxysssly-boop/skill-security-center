"""SSC Web Dashboard - Pure standard library HTTP server.

Endpoints:
  GET  /health        - Health check (no auth required)
  GET  /api/status    - System status
  GET  /api/skills    - Skill list
  GET  /api/scan/<n>  - Trigger scan
  GET  /api/route     - Route query
  GET  /api/quality   - Quality report
  GET  /api/history   - Scan history
  GET  /api/metrics   - Prometheus format metrics
  GET  /api/jobs/active - Active job list
  GET  /              - Dashboard HTML
  GET  /favicon.ico   - Empty response
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from ssc.config import get_config
from ssc.job_manager import CircuitBreakerOpen, JobManager
from ssc.loader import add_feedback, get_scan_history, get_watch_report, init_db, load_index
from ssc.models import ScanJob, ScanResult
from ssc.quality import evaluate_all, grade_distribution
from ssc.router import get_feedback_boosts, route
from ssc.scanner import CachedScanner, EmbeddedProvider
from ssc.utils import get_logger
from ssc.web_auth import require_auth

logger = get_logger("web")

# Global state
_db_conn = None
_job_manager = None
_skills_cache: list = []
_skills_cache_time = 0.0


class SSCRequestHandler(BaseHTTPRequestHandler):
    """SSC HTTP request handler."""

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Log the route, not the query string or authorization header.
        logger.debug("%s %s %s %s", self.client_address[0], self.command, urlparse(self.path).path, code)

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("HTTP server message from %s", self.client_address[0])

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1:18861")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, status: int = 200) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json({"error": message}, status)

    def _check_auth(self) -> bool:
        global _db_conn
        if _db_conn is None:
            self._send_error_json(503, "Service not ready: database not initialized")
            return False
        ok, err = require_auth(
            _db_conn,
            self.path,
            dict(self.headers),
        )
        if not ok:
            self._send_error_json(401, err)
        return ok

    def _get_query_params(self) -> dict[str, str]:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        return {k: v[0] for k, v in params.items()}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/favicon.ico":
            self._handle_favicon()
            return
        if path == "/":
            self._handle_dashboard()
            return
        if path == "/health":
            self._handle_health()
            return

        if not self._check_auth():
            return

        if path == "/api/status":
            self._handle_status()
        elif path == "/api/skills":
            self._handle_skills()
        elif path.startswith("/api/scan/"):
            self._send_error_json(405, "Use POST for scan requests")
        elif path == "/api/route":
            self._handle_route()
        elif path == "/api/quality":
            self._handle_quality()
        elif path == "/api/history":
            self._handle_history()
        elif path == "/api/alerts":
            self._handle_alerts()
        elif path == "/api/alerts/ack-all":
            self._send_error_json(405, "Use POST to acknowledge alerts")
        elif path == "/api/alerts/stream":
            self._handle_alerts_stream()
        elif path == "/api/metrics":
            self._handle_metrics()
        elif path == "/api/jobs/active":
            self._handle_active_jobs()
        elif path.startswith("/api/job/"):
            self._handle_job_status(path[len("/api/job/"):])
        elif path == "/api/feedback":
            self._send_error_json(405, "Use POST for feedback")
        elif path == "/api/whitelist":
            self._handle_whitelist()
        else:
            self._send_error_json(404, "Not found")

    def _handle_favicon(self) -> None:
        self.send_response(204)
        self.end_headers()

    def _handle_health(self) -> None:
        self._send_json({"status": "ok", "version": "1.0.0"})

    def _handle_dashboard(self) -> None:
        self._send_html(_DASHBOARD_HTML)

    def _handle_status(self) -> None:
        global _skills_cache, _skills_cache_time, _db_conn
        cfg = get_config()
        skills = _skills_cache
        provider = EmbeddedProvider()
        try:
            latest_watch = get_watch_report(_db_conn) if _db_conn is not None else None
        except (sqlite3.Error, ValueError):
            self._send_error_json(503, "Stored watch status is temporarily unavailable")
            return
        self._send_json({
            "version": "1.0.0",
            "skills_count": len(skills),
            "skills_dir": str(cfg.skills_dir),
            "data_dir": str(cfg.data_dir),
            "security_gate": provider.is_available(),
            "skills_cache_age": int(time.time() - _skills_cache_time) if _skills_cache_time else -1,
            "latest_watch": latest_watch,
        })

    def _handle_skills(self) -> None:
        global _skills_cache
        self._send_json({"skills": [{"name": s.name, "category": s.category, "description": s.description[:100]} for s in _skills_cache]})

    def _handle_scan(self, skill_name: str) -> None:
        global _db_conn, _skills_cache, _job_manager
        if not _job_manager:
            self._send_error_json(503, "JobManager not initialized")
            return
        skill = next((s for s in _skills_cache if s.name == skill_name), None)
        if not skill:
            self._send_error_json(404, f"Skill not found: {skill_name}")
            return
        job = ScanJob(skill_name=skill.name, skill_path=skill.path, priority=1)
        try:
            job_id = _job_manager.submit(job)
        except CircuitBreakerOpen:
            self._send_error_json(503, "Scans are temporarily paused; try again later")
            return
        self._send_json({"job_id": job_id, "skill_name": skill_name, "status": "submitted"})

    def _handle_route(self) -> None:
        global _skills_cache
        params = self._get_query_params()
        query = params.get("q", "")
        if not query:
            self._send_error_json(400, "Missing query parameter: q")
            return
        results = route(query, _skills_cache, feedback_boosts=get_feedback_boosts(_db_conn))
        self._send_json({
            "query": query,
            "results": [
                {"name": r.name, "score": r.score, "reasons": r.reasons, "boost_reason": r.boost_reason}
                for r in results
            ],
        })

    def _handle_quality(self) -> None:
        global _skills_cache
        cfg = get_config()
        evaluated = evaluate_all(cfg.skills_dir, _skills_cache)
        dist = grade_distribution(evaluated)
        self._send_json({"distribution": dist, "skills": evaluated[:50]})

    def _handle_history(self) -> None:
        global _db_conn
        if not _db_conn:
            self._send_error_json(503, "DB not ready")
            return
        history = get_scan_history(_db_conn, limit=50)
        self._send_json({"history": history})

    def _handle_alerts(self) -> None:
        from ssc.alerts import get_alert_store

        params = self._get_query_params()
        if params.get("action") == "ack_all":
            self._send_error_json(405, "Use POST /api/alerts/ack-all")
            return
        try:
            limit = int(params.get("limit", 50))
            if not 1 <= limit <= 200:
                raise ValueError("outside the supported range")
        except ValueError:
            self._send_error_json(400, "limit must be from 1 to 200")
            return
        try:
            store = get_alert_store()
            report = {"alerts": [a.to_dict() for a in store.recent(limit=limit)], "stats": store.stats()}
        except (OSError, sqlite3.Error):
            self._send_error_json(503, "Local notifications are temporarily unavailable")
            return
        self._send_json(report)

    def _handle_alerts_stream(self) -> None:
        # A bounded SSE snapshot avoids occupying the single-threaded local server.
        # EventSource clients may reconnect for the next persisted snapshot.
        from ssc.alerts import get_alert_store

        try:
            store = get_alert_store()
            frame = {"type": "snapshot", "unack": store.unacknowledged_count(),
                     "alerts": [a.to_dict() for a in store.recent()]}
        except (OSError, sqlite3.Error):
            self._send_error_json(503, "Local notifications are temporarily unavailable")
            return
        payload = ("retry: 3000\ndata: " + json.dumps(frame) + "\n\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _handle_metrics(self) -> None:
        global _db_conn, _skills_cache
        cfg = get_config()
        lines = [
            f'ssc_skills_total{{}} {len(_skills_cache)}',
            f'ssc_web_port{{}} {cfg.web_port}',
        ]
        body = "\n".join(lines).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_active_jobs(self) -> None:
        global _job_manager
        if not _job_manager:
            self._send_json({"jobs": []})
            return
        results = _job_manager.get_all_results()
        active = [r for r in results if r.state.value in ("queued", "running")]
        self._send_json({"jobs": [{"job_id": r.job_id, "skill_name": r.skill_name, "state": r.state.value} for r in active]})

    def _handle_job_status(self, job_id: str) -> None:
        global _job_manager
        if not _job_manager:
            self._send_error_json(503, "JobManager not ready")
            return
        result = _job_manager.get_result(job_id)
        if not result:
            self._send_error_json(404, f"Job not found: {job_id}")
            return
        data = {"job_id": result.job_id, "skill_name": result.skill_name, "state": result.state.value, "error": result.error, "duration": result.duration}
        if result.result:
            data["scan"] = result.result.summary()
        self._send_json(data)

    def _handle_feedback(self) -> None:
        global _db_conn
        if not _db_conn:
            self._send_error_json(503, "DB not ready")
            return
        params = self._get_query_params()
        name = params.get("name", "")
        verdict = params.get("verdict", "")
        query_text = params.get("query", "")
        if not name or verdict not in ("relevant", "irrelevant"):
            self._send_error_json(400, "Missing name or invalid verdict")
            return
        add_feedback(_db_conn, name, verdict, query_text, source="web")
        self._send_json({"ok": True})

    def _handle_whitelist(self) -> None:
        self._send_json({"message": "Use CLI: ssc whitelist add/remove/list <name>"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if not self._check_auth():
            return

        if path.startswith("/api/scan/"):
            self._handle_scan(path[len("/api/scan/"):])
        elif path == "/api/feedback":
            self._handle_feedback()
        elif path == "/api/alerts/ack-all":
            from ssc.alerts import get_alert_store

            try:
                count = get_alert_store().acknowledge_all()
            except (OSError, sqlite3.Error):
                self._send_error_json(503, "Could not acknowledge the local notifications")
                return
            self._send_json({"acknowledged": count})
        else:
            self._send_error_json(405, "Method not allowed for this endpoint")


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSC Dashboard</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;background:#0d1117;color:#c9d1d9;min-height:100vh}
.container{max-width:1200px;margin:0 auto;padding:20px}
header{display:flex;justify-content:space-between;align-items:center;padding:16px 0;border-bottom:1px solid #21262d}
h1{font-size:1.5em;color:#58a6ff}
.card{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:20px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
.stat-value{font-size:2em;font-weight:700;color:#58a6ff}
.stat-label{font-size:0.85em;color:#8b949e;margin-top:4px}
button{background:#238636;color:#fff;border:none;padding:8px 16px;border-radius:6px;cursor:pointer;font-size:14px}
button:hover{background:#2ea043}
input{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 12px;border-radius:6px;font-size:14px;width:300px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #21262d}
th{color:#8b949e;font-weight:600;font-size:0.85em;text-transform:uppercase}
.pass{color:#3fb950} .fail{color:#f85149} .warn{color:#d29922}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600}
.badge-pass{background:#0d3320;color:#3fb950} .badge-fail{background:#3d1418;color:#f85149}
#status-bar{padding:8px 16px;background:#161b22;border-radius:6px;font-size:13px;color:#8b949e;margin-bottom:16px}
</style>
</head>
<body>
<div class="container">
<header>
<h1>SSC Dashboard</h1>
<div id="status-bar" role="status">Not connected</div>
</header>
<div class="card">
<form id="connect" autocomplete="off">
<label for="token-input">Local access token</label>
<input type="password" id="token-input" required>
<button type="submit">Connect</button>
<button type="button" id="refresh" disabled>Refresh</button>
</form>
<p>Generate a token in your own terminal with <code>ssc web --issue-token</code>.</p>
</div>
<div class="grid" id="stats"></div>
<div class="card">
<h3>Indexed skills</h3>
<ul id="skills"></ul>
<p id="scan-status" role="status"></p>
</div>
<div class="card">
<h3 style="margin-bottom:12px">Scan History</h3>
<table><thead><tr><th>Skill</th><th>Status</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Time</th></tr></thead>
<tbody id="history"></tbody></table>
</div>
<div class="card">
<h3 style="margin-bottom:12px">Quality Distribution</h3>
<div id="quality" style="display:flex;gap:20px;font-size:1.2em"></div>
</div>
<div class="card">
<h3>Local notifications</h3>
<p id="watch-summary">Connect to see recorded watch status.</p>
<ul id="alerts"></ul>
<p id="alert-status" role="status"></p>
<button type="button" id="ack-alerts" disabled>Mark all local notifications read</button>
</div>
</div>
<script>
let accessToken = "";
let refreshVersion = 0;
let loginVersion = 0;
const byId = id => document.getElementById(id);
const pause = () => new Promise(resolve => setTimeout(resolve, 1000));

function clearDashboard(message) {
    byId("status-bar").textContent = message;
    ["stats", "skills", "history", "quality", "scan-status", "alerts", "alert-status"].forEach(
        id => byId(id).replaceChildren());
    byId("watch-summary").textContent = "Connect to see recorded watch status.";
    byId("ack-alerts").disabled = true;
    byId("refresh").disabled = true;
}

async function api(path, method = "GET") {
    const session = loginVersion;
    const response = await fetch(path, {method, headers: {Authorization: "Bearer " + accessToken}});
    if (!response.ok) {
        if (response.status === 401) {
            const message = "Token not accepted. Enter your current local token.";
            if (session === loginVersion) {
                accessToken = "";
                loginVersion++;
                refreshVersion++;
                clearDashboard(message);
            }
            throw new Error(message);
        }
        throw new Error("Request failed (HTTP " + response.status + ")");
    }
    return response.json();
}

function textNode(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
}

async function scan(skill, button) {
    button.disabled = true;
    const session = loginVersion;
    const notice = byId("scan-status");
    notice.textContent = "Scanning " + skill + "…";
    try {
        const job = await api("/api/scan/" + encodeURIComponent(skill), "POST");
        for (let i = 0; i < 30; i++) {
            const result = await api("/api/job/" + encodeURIComponent(job.job_id));
            if (session !== loginVersion) return;
            if (result.scan || !["queued", "running"].includes(result.state)) {
                const report = result.scan;
                notice.textContent = skill + ": " + (report ? report.status : result.state)
                    + (report ? (report.source === "cache" ? " (cached result, " : " (")
                       + report.files_scanned + " files in this report)" : "");
                await refresh();
                return;
            }
            await pause();
        }
        if (session === loginVersion) notice.textContent = "Scan still running. Refresh later to see its history.";
    } catch (error) {
        if (session === loginVersion) notice.textContent = error.message;
    } finally {
        button.disabled = false;
    }
}

async function refresh() {
    const version = ++refreshVersion;
    try {
        const [status, catalog, history, quality, notices] = await Promise.all([
            api("/api/status"), api("/api/skills"), api("/api/history"), api("/api/quality"), api("/api/alerts"),
        ]);
        if (version !== refreshVersion) return;
        byId("status-bar").textContent = "Skills: " + status.skills_count
            + " | Gate script: " + (status.security_gate ? "Installed" : "Missing") + " | v" + status.version;
        byId("stats").textContent = status.skills_count
            ? "Select an indexed skill to scan, or view the recorded results below."
            : "No indexed skills. Configure SSC_SKILLS_DIR and .index.json, then restart.";
        const items = catalog.skills.map(skill => {
            const row = textNode("li", skill.name + " (" + skill.category + ") ");
            const button = textNode("button", "Scan");
            button.addEventListener("click", () => scan(skill.name, button));
            row.append(button);
            return row;
        });
        byId("skills").replaceChildren(...items);
        const rows = history.history.slice(0, 20).map(entry => {
            const row = document.createElement("tr");
            [entry.skill_name, entry.status, entry.critical, entry.high, entry.medium, entry.low,
                new Date(entry.scanned_at * 1000).toLocaleString()]
                .forEach(value => { row.insertCell().textContent = value; });
            return row;
        });
        if (!rows.length) {
            const row = document.createElement("tr");
            const cell = row.insertCell();
            cell.colSpan = 7;
            cell.textContent = "No scan history yet.";
            rows.push(row);
        }
        byId("history").replaceChildren(...rows);
        byId("quality").replaceChildren(...Object.entries(quality.distribution)
            .map(([grade, count]) => textNode("span", grade + ": " + count)));
        const watch = status.latest_watch;
        byId("watch-summary").textContent = watch
            ? "Last recorded watch: " + watch.state + " at " + new Date(watch.checked_at * 1000).toLocaleString()
              + " | scanned: " + watch.scanned + ", cached: " + watch.cached
            : "No recorded watch checks.";
        const alerts = notices.alerts.slice(0, 10).map(alert =>
            textNode("li", alert.message + (alert.acknowledged ? " (read)" : " (unread)")));
        byId("alerts").replaceChildren(...(alerts.length ? alerts : [textNode("li", "No local notifications.")]));
        byId("ack-alerts").disabled = !notices.stats.unacknowledged;
        byId("refresh").disabled = false;
    } catch (error) {
        if (version !== refreshVersion) return;
        clearDashboard(error.message);
    }
}

byId("connect").addEventListener("submit", event => {
    event.preventDefault();
    loginVersion++;
    clearDashboard("Connecting…");
    accessToken = byId("token-input").value.trim();
    byId("token-input").value = "";
    refresh();
});
byId("refresh").addEventListener("click", refresh);
byId("ack-alerts").addEventListener("click", async () => {
    const session = loginVersion;
    byId("ack-alerts").disabled = true;
    try {
        const response = await api("/api/alerts/ack-all", "POST");
        if (session !== loginVersion) return;
        byId("alert-status").textContent = "Marked read: " + response.acknowledged;
        await refresh();
    } catch (error) {
        if (session !== loginVersion) return;
        byId("ack-alerts").disabled = false;
        byId("alert-status").textContent = error.message;
    }
});
</script>
</body>
</html>"""


def create_server() -> HTTPServer:
    cfg = get_config()
    return HTTPServer((cfg.web_host, cfg.web_port), SSCRequestHandler)


def start_web_server() -> None:
    global _db_conn, _job_manager, _skills_cache, _skills_cache_time

    cfg = get_config()
    provider = EmbeddedProvider(timeout=cfg.single_scan_timeout)

    def execute_job(job: ScanJob) -> ScanResult:
        # Each worker owns its connection. Reuse the CLI scan/cache/history path.
        with closing(sqlite3.connect(cfg.db_path, timeout=5)) as conn:
            return CachedScanner(provider, conn).scan(job.skill_name, job.skill_path)

    _db_conn = init_db()
    try:
        _job_manager = JobManager(executor=execute_job)
        _skills_cache = load_index()
        _skills_cache_time = time.time()

        with create_server() as server:
            host, port = server.server_address[:2]
            logger.info(f"SSC Web server started: http://{host}:{port}")
            print("\nSSC Web Dashboard started")
            print(f"   URL: http://{host}:{port}/")
            print("   Generate a local access token: ssc web --issue-token")
            print("   Press Ctrl+C to stop\n")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                logger.info("Web server stopped")
    finally:
        if _job_manager:
            _job_manager.stop()
        _db_conn.close()
        _db_conn = None
