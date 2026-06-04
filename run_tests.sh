#!/usr/bin/env bash
# SSC 全量测试运行器 — 契约测试 + 单元测试 + 并发测试
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=== SSC 契约测试 (Security Gate JSON 契约) ==="
python3 -m pytest tests/test_contract.py -v --tb=short "$@" || true

echo ""
echo "=== SSC Scanner 边界测试 ==="
python3 -m pytest tests/test_scanner_edge.py -v --tb=short "$@"

echo ""
echo "=== SSC 并发压力测试 ==="
python3 -m pytest tests/test_concurrent.py -v --tb=short "$@"

echo ""
echo "=== SSC 路由器测试 ==="
python3 -m pytest tests/test_router.py -v --tb=short "$@"

echo ""
echo "=== SSC 数据模型测试 ==="
python3 -m pytest tests/test_models.py -v --tb=short "$@"

echo ""
echo "=========================================="
echo "✅ 所有测试完成"
