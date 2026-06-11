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
        try:
            rows = self._conn.execute("SELECT id,timestamp,level,category,message,skill,details,acknowledged FROM alerts ORDER BY timestamp DESC LIMIT ?", (self._max_memory,)).fetchall()
            for row in reversed(rows):
                self._recent.append(Alert(id=row[0], timestamp=row[1], level=row[2], category=row[3], message=row[4], skill=row[5], details=row[6], acknowledged=bool(row[7])))
        except Exception:
            pass

    def emit(self, level, message, category=None, skill='', details=''):
        now = datetime.now(timezone.utc)
        alert = Alert(id=uuid.uuid4().hex[:12], timestamp=now.isoformat(), level=level, category=_auto_categorize(message, category), message=message, skill=skill, details=details, acknowledged=False)
        with self._lock:
            self._recent.append(alert)
            if self._conn:
                try:
                    self._conn.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,0)", (alert.id, alert.timestamp, alert.level, alert.category, alert.message, alert.skill, alert.details))
                    self._conn.commit()
                except Exception as e:
                    logger.warning(f"Alert DB write failed: {e}")
        self._fan_out(alert)
        return alert

    def recent(self, limit=50, level=None, category=None, unack_only=False):
        with self._lock:
            alerts = list(self._recent)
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
            for a in self._recent:
                if a.id == alert_id:
                    a.acknowledged = True
                    break
            if self._conn:
                try:
                    self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
                    self._conn.commit()
                except Exception:
                    pass
        return True

    def acknowledge_all(self):
        count = 0
        with self._lock:
            for a in self._recent:
                if not a.acknowledged:
                    a.acknowledged = True
                    count += 1
            if self._conn:
                try:
                    self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
                    self._conn.commit()
                except Exception:
                    pass
        return count

    def unacknowledged_count(self):
        with self._lock:
            return sum(1 for a in self._recent if not a.acknowledged)

    def stats(self):
        with self._lock:
            alerts = list(self._recent)
        bl, bc = {}, {}
        for a in alerts:
            bl[a.level] = bl.get(a.level, 0) + 1
            bc[a.category] = bc.get(a.category, 0) + 1
        return {"total": len(alerts), "unacknowledged": sum(1 for a in alerts if not a.acknowledged), "by_level": bl, "by_category": bc}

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
