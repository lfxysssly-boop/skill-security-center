"""SSC alert notifications - Web UI alert center only.

Future: email/webhook/DingTalk/Feishu integration.
Currently all alerts are surfaced through the Web Dashboard alert center.
"""

from __future__ import annotations

from ssc.utils import get_logger

logger = get_logger("notify")
