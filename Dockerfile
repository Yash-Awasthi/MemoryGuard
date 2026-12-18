FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    FASTEMBED_CACHE_PATH=/opt/models \
    MEMORYGUARD_EMBEDDING_CACHE_DIR=/opt/models \
    MEMORYGUARD_DATABASE_PATH=/data/memoryguard.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && python -c "from fastembed import TextEmbedding; TextEmbedding(model_name='BAAI/bge-small-en-v1.5', cache_dir='/opt/models')" \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin memoryguard \
    && mkdir -p /data /opt/models \
    && chown -R memoryguard:memoryguard /data /opt/models /app

USER memoryguard

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD python -c "import json,urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4); assert json.load(r)['status']=='ok'"

ENTRYPOINT ["memoryguard"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
