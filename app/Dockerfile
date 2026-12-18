FROM node:22-alpine AS builder

WORKDIR /build/app
COPY app/package.json app/package-lock.json ./
RUN npm ci

COPY app/ ./
ENV EXPO_NO_TELEMETRY=1
# Leave EXPO_PUBLIC_API_URL unset for same-origin reverse proxy deployments (/api/* & /ws/*)
ARG EXPO_PUBLIC_API_URL=""
ENV EXPO_PUBLIC_API_URL=${EXPO_PUBLIC_API_URL}
RUN npx expo export -p web

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    NIDS_WEB_HOST=0.0.0.0 \
    NIDS_WEB_PORT=8081

WORKDIR /app/app

RUN pip install --upgrade pip && pip install starlette uvicorn

COPY app/serve_web.py ./serve_web.py
COPY app/src/assets/images ./src/assets/images
COPY --from=builder /build/app/dist ./dist

RUN useradd -m -u 10002 nidsweb && chown -R nidsweb:nidsweb /app
USER nidsweb

EXPOSE 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/runtime-status.json', timeout=3)"

CMD ["python", "serve_web.py"]
