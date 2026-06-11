#!/usr/bin/env bash
# SSC Pre-commit Hook — 防止敏感信息泄露
set -euo pipefail

echo "🔍 检查敏感信息..."

# 获取暂存区的文件（只检查 ssc/ 目录，排除 pre-commit 脚本本身）
FILES=$(git diff --cached --name-only --diff-filter=ACM | grep "^ssc/" | grep -v "pre-commit-check.sh" || true)

if [ -z "$FILES" ]; then
    echo "✅ 无 SSC 文件变更，跳过检查"
    exit 0
fi

FAIL=0

# 检查硬编码绝对路径（通用：/home/*, /root/*, /Users/*）
if echo "$FILES" | xargs grep -lE '/home/[^~]|/root/|/Users/' 2>/dev/null | grep -v ".gitignore" | grep -v "pre-commit-check.sh"; then
    echo "❌ 发现硬编码绝对路径"
    echo "   请改用 Path.home() 或占位符 ~/"
    FAIL=1
fi

# 检查 Windows 路径
if echo "$FILES" | xargs grep -l '[A-Z]:\\\\' 2>/dev/null; then
    echo "❌ 发现 Windows 路径"
    FAIL=1
fi

# 检查内网 IP
if echo "$FILES" | xargs grep -l '192\.168\.\|10\.0\.\|172\.16\.\|172\.17\.\|172\.18\.\|172\.19\.\|172\.2' 2>/dev/null; then
    echo "❌ 发现内网 IP 地址"
    FAIL=1
fi

# 检查硬编码 Token/Key（32位以上连续字母数字）
if echo "$FILES" | xargs grep -lE '[a-zA-Z0-9]{32,}' 2>/dev/null | grep -v ".gitignore" | grep -v "model-hashes.sha256"; then
    echo "⚠️  发现疑似硬编码 Token/Key，请确认是否为占位符"
fi

# 检查过程文档关键词
if echo "$FILES" | xargs grep -l -E "报告|总结|进度|汇报|记录|中间|临时|草稿" 2>/dev/null; then
    echo "⚠️  发现疑似过程文档关键词，请确认文件是否属于交付件"
fi

if [ $FAIL -eq 1 ]; then
    echo ""
    echo "❌ 提交被拒绝：发现敏感信息"
    echo "请修复后重新提交"
    exit 1
fi

echo "✅ 敏感信息检查通过"
exit 0
