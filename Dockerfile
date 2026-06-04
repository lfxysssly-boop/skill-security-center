# Stage 1: 构建阶段
FROM python:3.12-slim AS builder
WORKDIR /app

# 复制源码
COPY . .

# 安装项目依赖 + pytest
RUN pip install --no-cache-dir -e . && \
    pip install --no-cache-dir pytest

# 运行测试
RUN python -m pytest tests/ -q --tb=line

# Stage 2: 运行阶段
FROM python:3.12-slim
WORKDIR /app

# 只复制运行时需要的文件
COPY ssc/ ./ssc/
COPY pyproject.toml .
# Create data dir (data/ is gitignored, may not exist)
RUN mkdir -p data/keys data/registry

# 清理不必要的文件
RUN find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true && \
    find . -type f -name "*.pyc" -delete 2>/dev/null || true

ENV SSC_WEB_HOST=0.0.0.0
EXPOSE 18861
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18861/')" || exit 1
CMD ["python", "-m", "ssc", "web"]
