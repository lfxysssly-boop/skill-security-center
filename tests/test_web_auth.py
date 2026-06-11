"""SSC Web 认证测试 — Token CRUD + 请求提取 + 权限校验."""

from __future__ import annotations

import sqlite3
import time

import pytest

from ssc.web_auth import (
    generate_token,
    get_or_create_token,
    validate_token,
    extract_token_from_request,
    require_auth,
    revoke_token,
    revoke_all_tokens,
    list_tokens,
)


# ─── Fixtures ─────────────────────────────────────────────


@pytest.fixture()
def conn(tmp_path):
    """创建内存 SQLite 并初始化 web_tokens 表."""
    db_path = tmp_path / "test.db"
    c = sqlite3.connect(str(db_path))
    c.execute("""
        CREATE TABLE web_tokens (
            token       TEXT PRIMARY KEY,
            created_at  REAL NOT NULL,
            last_used   REAL DEFAULT 0,
            description TEXT DEFAULT ''
        )
    """)
    c.commit()
    yield c
    c.close()


# ─── generate_token ───────────────────────────────────────


class TestGenerateToken:
    def test_returns_nonempty_string(self, conn):
        token = generate_token(conn)
        assert isinstance(token, str)
        assert len(token) > 0

    def test_token_stored_in_db(self, conn):
        token = generate_token(conn, description="test")
        row = conn.execute(
            "SELECT description FROM web_tokens WHERE token = ?", (token,)
        ).fetchone()
        assert row is not None
        assert row[0] == "test"

    def test_multiple_tokens_unique(self, conn):
        t1 = generate_token(conn)
        t2 = generate_token(conn)
        assert t1 != t2

    def test_default_description(self, conn):
        token = generate_token(conn)
        row = conn.execute(
            "SELECT description FROM web_tokens WHERE token = ?", (token,)
        ).fetchone()
        assert row[0] == "default"


# ─── get_or_create_token ──────────────────────────────────


class TestGetOrCreateToken:
    def test_creates_when_empty(self, conn):
        token = get_or_create_token(conn)
        assert len(token) > 0
        # Should exist in DB
        assert validate_token(conn, token)

    def test_returns_existing(self, conn):
        t1 = generate_token(conn, "first")
        t2 = get_or_create_token(conn)
        # Should return the most recent existing token
        assert t2 == t1


# ─── validate_token ───────────────────────────────────────


class TestValidateToken:
    def test_valid_token(self, conn):
        token = generate_token(conn)
        assert validate_token(conn, token) is True

    def test_invalid_token(self, conn):
        assert validate_token(conn, "nonexistent") is False

    def test_empty_token(self, conn):
        assert validate_token(conn, "") is False

    def test_revoked_token_invalid(self, conn):
        token = generate_token(conn)
        revoke_token(conn, token)
        assert validate_token(conn, token) is False


# ─── extract_token_from_request ───────────────────────────


class TestExtractToken:
    def test_from_query_param(self):
        token = extract_token_from_request(
            "/api/status?token=abc123", {}
        )
        assert token == "abc123"

    def test_from_bearer_header(self):
        token = extract_token_from_request(
            "/api/status", {"authorization": "Bearer mytoken456"}
        )
        assert token == "mytoken456"

    def test_query_param_takes_precedence(self):
        token = extract_token_from_request(
            "/api/status?token=from_query",
            {"authorization": "Bearer from_header"},
        )
        assert token == "from_query"

    def test_no_token_returns_empty(self):
        token = extract_token_from_request("/api/status", {})
        assert token == ""

    def test_malformed_auth_header(self):
        token = extract_token_from_request(
            "/api/status", {"authorization": "Basic abc123"}
        )
        assert token == ""


# ─── require_auth ─────────────────────────────────────────


class TestRequireAuth:
    def test_valid_token_passes(self, conn):
        token = generate_token(conn)
        ok, err = require_auth(
            conn, f"/api/status?token={token}", {}
        )
        assert ok is True
        assert err == ""

    def test_invalid_token_fails(self, conn):
        ok, err = require_auth(conn, "/api/status?token=bad", {})
        assert ok is False
        assert "Unauthorized" in err

    def test_missing_token_fails(self, conn):
        ok, err = require_auth(conn, "/api/status", {})
        assert ok is False
        assert "Unauthorized" in err


# ─── revoke_token ─────────────────────────────────────────


class TestRevokeToken:
    def test_revoke_existing(self, conn):
        token = generate_token(conn)
        assert revoke_token(conn, token) is True
        assert validate_token(conn, token) is False

    def test_revoke_nonexistent(self, conn):
        assert revoke_token(conn, "nope") is False

    def test_revoke_only_target(self, conn):
        t1 = generate_token(conn)
        t2 = generate_token(conn)
        revoke_token(conn, t1)
        assert validate_token(conn, t2) is True


# ─── revoke_all_tokens ────────────────────────────────────


class TestRevokeAllTokens:
    def test_revoke_all(self, conn):
        generate_token(conn)
        generate_token(conn)
        generate_token(conn)
        count = revoke_all_tokens(conn)
        assert count == 3
        # All should be gone
        rows = conn.execute("SELECT COUNT(*) FROM web_tokens").fetchone()[0]
        assert rows == 0

    def test_revoke_all_empty(self, conn):
        count = revoke_all_tokens(conn)
        assert count == 0


# ─── list_tokens ──────────────────────────────────────────


class TestListTokens:
    def test_list_masks_token(self, conn):
        generate_token(conn, description="test-list")
        result = list_tokens(conn)
        assert len(result) == 1
        assert result[0]["token_prefix"].endswith("...")
        assert result[0]["description"] == "test-list"

    def test_list_empty(self, conn):
        result = list_tokens(conn)
        assert result == []

    def test_list_multiple(self, conn):
        generate_token(conn, "a")
        generate_token(conn, "b")
        result = list_tokens(conn)
        assert len(result) == 2
