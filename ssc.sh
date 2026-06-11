#!/usr/bin/env bash
# SSC — Skill Security Center 启动器
# 用法: ./ssc.sh [scan|route|quality|verify|status|doctor|web] [args...]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
python3 -m ssc "$@"
