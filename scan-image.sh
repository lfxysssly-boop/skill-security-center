#!/usr/bin/env bash
# SSC Docker 安全扫描脚本
# 在有 Docker 和 trivy 的环境中运行
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=== SSC Docker 安全扫描 ==="

# 1. 构建镜像
echo "[1/3] Building image..."
docker build -t ssc:latest .

# 2. 获取镜像信息
echo "[2/3] Image info:"
docker images ssc:latest --format "Size: {{.Size}}  Created: {{.CreatedSince}}"

# 3. 安全扫描
echo "[3/3] Security scan..."
if command -v trivy &>/dev/null; then
    trivy image --severity HIGH,CRITICAL ssc:latest | tee data/trivy-report.txt
elif command -v docker &>/dev/null && docker scout version &>/dev/null 2>&1; then
    docker scout cves ssc:latest | tee data/trivy-report.txt
else
    echo "⚠️  Neither trivy nor docker scout available."
    echo "   Install trivy: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin"
    echo "   Or run: docker scout cves ssc:latest"
    exit 1
fi

echo ""
echo "✅ Scan complete. Report saved to data/trivy-report.txt"
