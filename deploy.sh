#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

echo '=== SSC Deploy ==='

# 1. 拉取最新代码
echo '[1/4] Pulling latest...'
git pull --rebase 2>/dev/null || echo 'Not a git repo, skipping pull'

# 2. 运行测试
echo '[2/4] Running tests...'
if ! python3 -m pytest tests/ -q --tb=line; then
    echo '❌ Tests failed! Rolling back...'
    LAST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo 'HEAD~1')
    git checkout "$LAST_TAG" 2>/dev/null || echo 'Cannot rollback (not a git repo)'
    exit 1
fi

# 3. Docker build & deploy
echo '[3/4] Building Docker image...'
docker compose build --no-cache

# 4. 启动服务
echo '[4/4] Starting service...'
docker compose up -d

echo '✅ Deploy complete!'
PORT=${SSC_WEB_PORT:-18861}
echo "   Dashboard: http://127.0.0.1:${PORT}/"
docker compose logs --tail=5
