#!/usr/bin/env bash
# SSC 全量测试运行器 — 运行所有测试
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=== SSC 全量测试 ==="
python3 -m pytest tests/ -v --tb=short "$@"

echo ""
echo "=========================================="
echo "✅ 所有测试完成"
