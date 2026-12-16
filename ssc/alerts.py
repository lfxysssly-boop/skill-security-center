"""SSC Alert Engine -- Web UI notification center."""

from __future__ import annotations
import json, logging, sqlite3, threading, time, uuid
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone, timedelta
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("ssc.alerts")

class AlertCategory(str, Enum):
    THREAT = "threat"
    INTEGRITY = "integrity"
    SYSTEM = "system"
    SCAN = "scan"
    DEPENDENCY = "dependency"

_CATEGORY_RULES = [
    ("RCE", AlertCategory.THREAT),
    ("eval(", AlertCategory.THREAT),
    ("injection", AlertCategory.THREAT),
    ("malware", AlertCategory.THREAT),
    ("tamper", AlertCategory.INTEGRITY),
    ("hash", AlertCategory.INTEGRITY),
    ("signature", AlertCategory.INTEGRITY),
    ("circuit", AlertCategory.SYSTEM),
    ("sandbox", AlertCategory.SYSTEM),
    ("timeout", AlertCategory.SYSTEM),
    ("scan complete", AlertCategory.SCAN),
    ("dependency", AlertCategory.DEPENDENCY),
    ("supply chain", AlertCategory.DEPENDENCY),
    ("typosquat", AlertCategory.DEPENDENCY),
]

def _auto_categorize(message, category=None):
    if category:
        return category
    for keyword, cat in _CATEGORY_RULES:
        if keyword.lower() in message.lower():
            return cat.value
    return AlertCategory.SYSTEM.value

@dataclass
class Alert:
    id: str
    timestamp: str
    level: str
    category: str
    message: str
    skill: str
    details: str
    acknowledged: bool
    def to_dict(self):
        return asdict(self)

class AlertStore:
    def __init__(self, db_path=None, max_memory=500):
        self._db_path = db_path
        self._conn = None
        self._lock = threading.Lock()
        self._max_memory = max_memory
        self._recent = deque(maxlen=max_memory)
        self._subscribers = []
        self._sub_lock = threading.Lock()
        if db_path:
            self._init_db(db_path)

    def _init_db(self, db_path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, level TEXT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL, skill TEXT DEFAULT '', details TEXT DEFAULT '', acknowledged INTEGER DEFAULT 0)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp DESC)")
        self._conn.commit()
    def _recent_rows(self):
        if self._conn is None:
            return list(self._recent)
        rows = self._conn.execute(
            "SELECT id,timestamp,level,category,message,skill,details,acknowledged "
            "FROM alerts ORDER BY timestamp DESC LIMIT ?", (self._max_memory,),
        ).fetchall()
        return [Alert(*row[:-1], acknowledged=bool(row[-1])) for row in rows]

    def emit(self, level, message, category=None, skill='', details=''):
        now = datetime.now(timezone.utc)
        alert = Alert(id=uuid.uuid4().hex[:12], timestamp=now.isoformat(), level=level, category=_auto_categorize(message, category), message=message, skill=skill, details=details, acknowledged=False)
        with self._lock:
            if self._conn is None:
                self._recent.append(alert)
            else:
                self._conn.execute(
                    "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,0)",
                    (alert.id, alert.timestamp, alert.level, alert.category, alert.message, alert.skill, alert.details),
                )
                self._conn.commit()
        self._fan_out(alert)
        return alert

    def recent(self, limit=50, level=None, category=None, unack_only=False):
        with self._lock:
            alerts = self._recent_rows()
        if level:
            alerts = [a for a in alerts if a.level == level]
        if category:
            alerts = [a for a in alerts if a.category == category]
        if unack_only:
            alerts = [a for a in alerts if not a.acknowledged]
        alerts.sort(key=lambda a: a.timestamp, reverse=True)
        return alerts[:limit]

    def acknowledge(self, alert_id):
        with self._lock:
            if self._conn is not None:
                cursor = self._conn.execute(
                    "UPDATE alerts SET acknowledged=1 WHERE id=? AND acknowledged=0", (alert_id,),
                )
                self._conn.commit()
                return cursor.rowcount != 0
            for alert in self._recent:
                if alert.id == alert_id and not alert.acknowledged:
                    alert.acknowledged = True
                    return True
            return False

    def acknowledge_all(self):
        with self._lock:
            if self._conn is not None:
                cursor = self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
                self._conn.commit()
                return cursor.rowcount
            count = 0
            for alert in self._recent:
                if not alert.acknowledged:
                    alert.acknowledged = True
                    count += 1
            return count

    def unacknowledged_count(self):
        return self.stats()["unacknowledged"]

    def stats(self):
        with self._lock:
            if self._conn is not None:
                total, pending = self._conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(acknowledged=0), 0) FROM alerts"
                ).fetchone()
                return {
                    "total": total,
                    "unacknowledged": pending,
                    "by_level": dict(self._conn.execute("SELECT level, COUNT(*) FROM alerts GROUP BY level")),
                    "by_category": dict(self._conn.execute("SELECT category, COUNT(*) FROM alerts GROUP BY category")),
                }
            alerts = self._recent_rows()
        levels, categories = {}, {}
        for alert in alerts:
            levels[alert.level] = levels.get(alert.level, 0) + 1
            categories[alert.category] = categories.get(alert.category, 0) + 1
        return {
            "total": len(alerts), "unacknowledged": sum(not a.acknowledged for a in alerts),
            "by_level": levels, "by_category": categories,
        }

    def subscribe(self):
        q = deque(maxlen=50)
        evt = threading.Event()
        with self._sub_lock:
            self._subscribers.append((q, evt))
        return q, evt

    def unsubscribe(self, q):
        with self._sub_lock:
            self._subscribers = [(qq, e) for qq, e in self._subscribers if qq is not q]

    def _fan_out(self, alert):
        with self._sub_lock:
            subs = list(self._subscribers)
        for q, evt in subs:
            try:
                q.append(alert)
                evt.set()
            except Exception:
                pass

_alert_store = None
_init_lock = threading.Lock()

def get_alert_store(db_path=None):
    global _alert_store
    if _alert_store is not None:
        return _alert_store
    with _init_lock:
        if _alert_store is not None:
            return _alert_store
        if db_path is None:
            from ssc.config import get_config

            db_path = get_config().data_dir / "alerts.db"
        _alert_store = AlertStore(db_path=db_path)
        return _alert_store

def send_threat_alert(skill_name, threat_level, threat_count, details=''):
    store = get_alert_store()
    message = f"Threat in {skill_name}: {threat_level.upper()} x{threat_count}"
    return store.emit(level=threat_level, message=message, category="threat", skill=skill_name, details=details)

def send_health_summary(total_scanned, new_threats, silent_threats, summary=''):
    store = get_alert_store()
    message = f"Scan: {total_scanned} skills, {new_threats} new threats"
    level = "critical" if new_threats > 0 else "info"
    return store.emit(level=level, message=message, category="scan", details=summary)
