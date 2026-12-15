# Stage 1: build and test
FROM python:3.12-slim AS builder
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e ".[dev]" && \
    python -m pytest tests/ -q --tb=line

# Stage 2: runtime
FROM python:3.12-slim
WORKDIR /app
COPY ssc/ ./ssc/
COPY pyproject.toml .
RUN mkdir -p data/keys data/registry
RUN find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true && \
    find . -type f -name "*.pyc" -delete 2>/dev/null || true
ENV SSC_WEB_HOST=0.0.0.0
EXPOSE 18861
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18861/health')" || exit 1
CMD ["python", "-m", "ssc", "web"]
