FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt backend/requirements.txt
# Install CPU-only PyTorch wheels first to avoid multi-GB CUDA dependencies
RUN pip install --upgrade pip \
    && pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.5.0" \
    && pip install -r backend/requirements.txt

COPY backend/ backend/

# Pre-build gitignored RF/ML artifacts during image build for fast container boot
RUN python -c "from pathlib import Path; from backend.ml.train import ensure_artifacts; ensure_artifacts(Path('backend/ml/artifacts'))"

RUN mkdir -p /data && useradd -m -u 10001 nids && chown -R nids:nids /app /data
USER nids

EXPOSE 8005

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8005/api/health', timeout=3)"

CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8005", "--workers", "1"]
