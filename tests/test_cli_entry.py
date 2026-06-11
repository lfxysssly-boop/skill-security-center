"""SSC CLI 入口测试 — parser、main、关键子命令.

测试覆盖：
  - build_parser: 子命令和参数注册
  - main(): 路由到正确的 handler
  - cmd_scan: --layers 标志
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "ssc"))

from ssc.cli import build_parser, main


# ─── build_parser ─────────────────────────────────────────


class TestBuildParser:
    def test_parser_creates(self):
        parser = build_parser()
        assert parser is not None

    def test_scan_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--skill", "my-skill"])
        assert args.command == "scan"
        assert args.skill == "my-skill"

    def test_scan_all_flag(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--all"])
        assert args.all is True

    def test_scan_layers_flag(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--layers"])
        assert args.layers is True

    def test_scan_force_flag(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--all", "--force"])
        assert args.force is True

    def test_scan_json_flag(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--all", "--json"])
        assert args.json_output is True

    def test_route_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["route", "analyze security"])
        assert args.command == "route"
        assert args.query == "analyze security"

    def test_quality_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["quality", "--top", "5"])
        assert args.command == "quality"
        assert args.top == 5

    def test_verify_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["verify", "my-skill"])
        assert args.command == "verify"
        assert args.name == "my-skill"

    def test_status_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["status"])
        assert args.command == "status"

    def test_doctor_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["doctor"])
        assert args.command == "doctor"

    def test_feedback_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["feedback", "my-skill", "relevant", "--query", "test"])
        assert args.command == "feedback"
        assert args.name == "my-skill"
        assert args.verdict == "relevant"

    def test_watch_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["watch", "--interval", "10"])
        assert args.command == "watch"
        assert args.interval == 10

    def test_maintenance_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["maintenance", "--retention", "30"])
        assert args.command == "maintenance"
        assert args.retention == 30

    def test_whitelist_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["whitelist", "list", "my-skill"])
        assert args.command == "whitelist"
        assert args.action == "list"

    def test_no_command_shows_help(self):
        parser = build_parser()
        args = parser.parse_args([])
        assert args.command is None


# ─── main() ───────────────────────────────────────────────


class TestMain:
    def test_no_args_returns_zero(self):
        """main() with no args should print help and return 0."""
        ret = main([])
        assert ret == 0

    def test_unknown_command_exits(self):
        """main(['nonexistent']) should raise SystemExit(2) from argparse."""
        with pytest.raises(SystemExit) as exc_info:
            main(["nonexistent"])
        assert exc_info.value.code == 2

    def test_scan_layers_calls_gate(self):
        """main(['scan', '--layers']) should delegate to _cmd_layers."""
        with patch("ssc.cli._cmd_layers", return_value=0):
            ret = main(["scan", "--layers"])
            assert ret == 0

    def test_scan_layers_gate_error(self):
        """main(['scan', '--layers']) should propagate gate error."""
        with patch("ssc.cli._cmd_layers", return_value=1):
            ret = main(["scan", "--layers"])
            assert ret == 1

    def test_verify_invalid_name(self):
        """main(['verify', 'bad name!!!']) should return 1 for invalid name."""
        ret = main(["verify", "bad name!!!"])
        assert ret == 1
