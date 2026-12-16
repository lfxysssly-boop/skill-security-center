"""SSC Web 认证 — Token 认证中间件.

- 使用 ssc web --regenerate-token 在本机终端显式生成 Token
- 所有 API 请求必须携带 ?token=... 或 Authorization: Bearer ...
- Token 存储在 SQLite web_tokens 表中
"""

from __future__ import annotations

import secrets
import sqlite3
import time
from urllib.parse import urlparse, parse_qs

from ssc.config import get_config
from ssc.utils import get_logger

logger = get_logger("web_auth")


def generate_token(conn: sqlite3.Connection, description: str = "default") -> str:
    """生成新 Token 并存入数据库.

    Returns:
        Token 字符串
    """
    cfg = get_config()
    token = secrets.token_urlsafe(cfg.web_token_bytes)
    conn.execute(
        "INSERT INTO web_tokens (token, created_at, description) VALUES (?, ?, ?)",
        (token, time.time(), description),
    )
    conn.commit()
    logger.info(f"Token 已生成: {description}")
    return token


def get_or_create_token(conn: sqlite3.Connection) -> str:
    """获取现有 Token 或创建新 Token."""
    row = conn.execute(
        "SELECT token FROM web_tokens ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    if row:
        return row[0]
    return generate_token(conn, "auto-generated")


def validate_token(conn: sqlite3.Connection, token: str) -> bool:
    """验证 Token 是否有效."""
    if not token:
        return False
    row = conn.execute(
        "SELECT 1 FROM web_tokens WHERE token = ?", (token,)
    ).fetchone()
    if row:
        # last_used update removed to avoid write contention
        # under concurrent web requests (SQLite lock errors).
        # Use update_token_last_used() explicitly when needed.
        return True
    return False


def extract_token_from_request(
    path: str,
    headers: dict[str, str],
) -> str:
    """从 HTTP 请求中提取 Token.

    优先级：
    1. URL query parameter: ?token=xxx
    2. Authorization header: Bearer xxx
    """
    # 1. Query parameter
    parsed = urlparse(path)
    params = parse_qs(parsed.query)
    if "token" in params:
        return params["token"][0]

    # 2. Authorization header
    auth = next((value for key, value in headers.items() if key.lower() == "authorization"), "")
    if auth.startswith("Bearer "):
        return auth[7:]

    return ""


def require_auth(
    conn: sqlite3.Connection,
    path: str,
    headers: dict[str, str],
) -> tuple[bool, str]:
    """认证检查.

    Returns:
        (是否通过, 错误信息)
    """
    token = extract_token_from_request(path, headers)
    if validate_token(conn, token):
        return True, ""
    return False, "Unauthorized: invalid or missing token"


def revoke_token(conn: sqlite3.Connection, token: str) -> bool:
    """吊销指定 Token.

    Returns:
        是否找到并吊销
    """
    row = conn.execute("SELECT 1 FROM web_tokens WHERE token = ?", (token,)).fetchone()
    if not row:
        return False
    conn.execute("DELETE FROM web_tokens WHERE token = ?", (token,))
    conn.commit()
    logger.info(f"Token 已吊销: {token[:8]}...")
    return True


def revoke_all_tokens(conn: sqlite3.Connection) -> int:
    """吊销所有 Token.

    Returns:
        吊销数量
    """
    count = conn.execute("SELECT COUNT(*) FROM web_tokens").fetchone()[0]
    conn.execute("DELETE FROM web_tokens")
    conn.commit()
    logger.info(f"已吊销所有 Token ({count} 个)")
    return count


def list_tokens(conn: sqlite3.Connection) -> list[dict]:
    """列出所有 Token（脱敏）."""
    rows = conn.execute(
        "SELECT token, created_at, last_used, description FROM web_tokens ORDER BY created_at DESC"
    ).fetchall()
    return [
        {
            "token_prefix": row[0][:8] + "...",
            "created_at": row[1],
            "last_used": row[2],
            "description": row[3],
        }
        for row in rows
    ]
