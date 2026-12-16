FROM python:3.12-slim AS builder
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY ssc/ ./ssc/
RUN python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.12-slim
WORKDIR /app
COPY --from=builder /wheels/ /wheels/
RUN python -m pip install --no-cache-dir --no-index /wheels/*.whl \
    && python -m pip check \
    && mkdir -p data/keys data/registry \
    && chown -R 10001:10001 /app/data
ENV HOME=/app/data SSC_SKILLS_DIR=/app/skills SSC_DATA_DIR=/app/data SSC_WEB_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 18861
HEALTHCHECK --interval=10s --timeout=5s CMD ["python", "-c", "import json,sys,urllib.request; r=urllib.request.urlopen('http://127.0.0.1:18861/health',timeout=3); sys.exit(r.status!=200 or json.load(r).get('status')!='ok')"]
CMD ["python", "-m", "ssc", "web"]
