# NIDS Sentinel

> **Full-stack hybrid Network Intrusion Detection System (NIDS)** pairing a **Python / FastAPI / Scapy / scikit-learn / PyTorch** detection engine with a real-time **React Native + Expo + Three.js** Security Operations Center (SOC) dashboard.

---

## Overview

NIDS Sentinel inspects live network traffic (via Scapy) or synthetic attack bursts, extracts NSL-KDD flow features over a 10-second sliding window, and evaluates every flow through both a **stateful signature/behavioral rule engine** and an **ML/DL ensemble** (Random Forest + Isolation Forest + PyTorch 1D-CNN). Correlated, deduplicated alerts and 1-second telemetry snapshots are persisted asynchronously and streamed over WebSockets to the SOC dashboard.

### Detection & Telemetry Pipeline

```mermaid
flowchart LR
  Ingress["Live NIC (Scapy) / Traffic Simulator"] --> Extractor["10s Flow & Feature Extractor (45 NSL-KDD dims)"]
  Extractor --> Rules["Stateful Rule Engine\n(SYN Flood, Port Scan, ICMP Sweep, SQLi)"]
  Extractor --> ML["ML/DL Ensemble\n(RF Binary + 1D-CNN + RF Multiclass + IsoForest)"]
  Rules --> Correlator["Alert Correlator & 2.5s Dedup"]
  ML --> Correlator
  Correlator --> DB["Async SQLite / PostgreSQL"]
  Correlator --> WS["WebSockets (/ws/alerts & /ws/telemetry)"]
  WS --> UI["Expo Web & Mobile SOC Dashboard"]
```

---

## Key Features

### Hybrid Detection Core
- **Stateful Rule Engine** ([rules.py](backend/detection/rules.py)):
  - `SQLI_SIGNATURE` (`CRITICAL` / `R2L`): Regex detection of SQL injection payloads (`UNION SELECT`, `' OR '1'='1`, `DROP TABLE`, `SLEEP(`, `--`).
  - `SYN_FLOOD` (`CRITICAL` / `DoS`): Flags `> 50` unacknowledged TCP SYNs within a `5s` sliding window.
  - `PORT_SCAN` (`HIGH` / `Probe`): Flags `> 15` unique destination ports from a source within `10s`.
  - `ICMP_SWEEP` (`MEDIUM` / `Probe`): Flags `> 12` unique ICMP destination hosts from a source within `10s`.
- **ML / Deep Learning Ensemble** ([ml_engine.py](backend/detection/ml_engine.py)):
  - **Random Forest (Binary) + PyTorch 1D-CNN**: Fused binary attack probability (`0.4 * rf_binary + 0.6 * cnn_confidence`).
  - **Random Forest (Multiclass)**: Classifies flows into `Normal`, `DoS`, `Probe`, `R2L`, or `U2R`.
  - **Isolation Forest**: Computes a normalized anomaly score (`0.0–1.0`) for outlier detection.
  - Pre-configured for **45 NSL-KDD features** ([model_metrics.json](backend/ml/artifacts/model_metrics.json)).
- **Correlation & Deduplication** ([correlator.py](backend/detection/correlator.py)): Fuses rule triggers and ML scores into unified alerts (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with a `2.5s` cooldown per `(src_ip, attack_family, rule_triggered)`.

### Interactive SOC Dashboard (`app/`)
- **Live Monitor** ([index.tsx](app/src/app/index.tsx)): Real-time WebSocket alert feed, severity KPI cards, packet/threat throughput chart, attack breakdown, capture/pause controls, and an alert inspection drawer (`AlertDetailSheet`).
- **Alert History** ([alerts.tsx](app/src/app/alerts.tsx)): Searchable, filterable, sortable alert archive with model benchmark comparisons and formula-safe CSV export.
- **Architecture & 3D Telemetry** ([architecture.tsx](app/src/app/architecture.tsx)): Interactive 3D WebGL system core (`SystemCore3D`), live 5-stage pipeline visualizer (`/ws/telemetry`), host telemetry profile, and dataset catalog.
- **Site-Wide Status Guard** ([serve_web.py](app/serve_web.py), [SystemStatusScreen.tsx](app/src/components/SystemStatusScreen.tsx)): Dynamic HTML shell with CSP/security headers, `/runtime-status.json`, and automatic fallback pages for `offline`, `maintenance`, `degraded`, and `critical_error` states.

### Production Hardening & Access Control
- **Authentication & RBAC** ([auth.py](backend/api/auth.py)): HMAC-SHA256 bearer tokens with `admin` and `viewer` roles, plus optional read-only public viewer access (`NIDS_ALLOW_PUBLIC_VIEWER`).
- **Rate Limiting & WebSocket Guards** ([rate_limit.py](backend/api/rate_limit.py), [ws_manager.py](backend/api/ws_manager.py)): Per-IP sliding-window rate limits on login, simulation, uploads, and CSV exports; WebSocket `Origin` verification, token authentication, and connection caps.
- **Input & Output Sanitization** ([validation.py](backend/api/validation.py)): Strict interface name validation, sandboxed CSV/TXT dataset uploads, formula-injection escaping on CSV exports, and XSS/control-character sanitization.
- **Data Retention** ([database.py](backend/storage/database.py)): Automatic startup and periodic pruning of expired `traffic_stats` and `alerts` rows.

---

## Project Structure

```text
nids/
├── app/                              # React Native + Expo SOC Frontend
│   ├── src/
│   │   ├── app/                      # Expo Router tabs (index, alerts, architecture, _layout)
│   │   ├── components/               # 3D WebGL core, pipeline visualizer, auth panel, charts
│   │   ├── lib/                      # API client, WebSocket helpers, theme, formatters
│   │   ├── store/                    # Zustand real-time store (alerts, stats, auth session)
│   │   └── types/                    # Shared TypeScript interfaces
│   ├── serve_web.py                  # Dynamic Starlette web server with CSP & status fallbacks
│   ├── Dockerfile                    # Multi-stage Node export + Python web server image
│   └── package.json
├── backend/                          # Python / FastAPI / ML Detection Backend
│   ├── api/
│   │   ├── main.py                   # FastAPI entrypoint, CORS, security headers
│   │   ├── routes.py                 # REST + WebSocket endpoints (/api/*, /ws/*)
│   │   ├── runtime.py                # Pipeline orchestrator, detection loop, retention pruning
│   │   ├── auth.py                   # HMAC-SHA256 bearer tokens & RBAC dependencies
│   │   ├── config.py                 # Environment variable configuration
│   │   ├── rate_limit.py             # Sliding-window HTTP rate limiter
│   │   ├── validation.py             # Input, upload, and CSV sanitization
│   │   └── ws_manager.py             # Bounded WebSocket connection registry
│   ├── capture/                      # LiveSniffer (Scapy), FlowWindowExtractor, TrafficSimulator
│   ├── detection/                    # StatefulRuleEngine, MLEngine, AlertCorrelator
│   ├── ml/                           # Preprocessing, training scripts, datasets catalog, artifacts
│   ├── storage/                      # Async SQLAlchemy engine, ORM models, retention pruning
│   ├── tests/                        # Pytest detection & security test suites
│   ├── Dockerfile                    # FastAPI image with pre-baked ML artifacts
│   └── requirements.txt
├── nginx/
│   └── nginx.conf                    # Same-origin reverse proxy for /, /api/, and /ws/
├── docker-compose.yml                # Full-stack deployment (backend + web + nginx proxy)
├── .env.example                      # Production environment configuration template
└── README.md
```

---

## Quick Start

### Option A: Docker Compose (Recommended for Hosting / Multi-User Access)

1. **Create and configure `.env`:**
   ```bash
   cp .env.example .env
   ```
   Update the required secrets and origins in `.env`:
   - `NIDS_ADMIN_PASSWORD`: Strong password for the `admin` account
   - `NIDS_JWT_SECRET`: Random 64-character secret for signing bearer tokens
   - `NIDS_ALLOWED_ORIGINS`: Your public origin(s) (e.g. `https://nids.example.com`)
   - `NIDS_ALLOW_PUBLIC_VIEWER`: `true` for read-only public dashboard + admin login button, or `false` to require login for all routes

2. **Build and launch the stack:**
   ```bash
   docker compose up --build -d
   ```
   Nginx exposes the unified application on port `80` (`NIDS_PUBLIC_PORT`), routing `/` to the web shell and `/api/` + `/ws/` to FastAPI on the same origin.

3. **Add HTTPS in production:** Place TLS termination (`https://` and `wss://`) in front of Nginx (Caddy, Cloudflare, Kubernetes Ingress, or a cloud load balancer).

---

### Option B: Local Development

#### One-Command Launcher (after installing deps & exporting `app/dist`)
```bash
python run_local.py
```

#### Or Run Manually

##### 1. Start the Backend (`127.0.0.1:8005`)
```bash
pip install -r backend/requirements.txt
uvicorn backend.api.main:app --host 127.0.0.1 --port 8005
```
> On first run without pre-built `rf_binary.joblib` / `rf_multiclass.joblib`, the backend automatically trains and caches the ML artifacts in `backend/ml/artifacts/`.

#### 2. Build & Serve the Web Frontend (`127.0.0.1:8081`)

**Linux / macOS:**
```bash
cd app
npm install
EXPO_NO_TELEMETRY=1 npx expo export -p web
python serve_web.py
```

**Windows (PowerShell):**
```powershell
cd app
npm install
$env:EXPO_NO_TELEMETRY = "1"
npx expo export -p web
python serve_web.py
```

Then open **http://127.0.0.1:8081** in your browser.

For live frontend hot-reloading during UI development, you can also run `npm --prefix app run web` instead of exporting `app/dist`.

---

## API & WebSocket Reference

| Endpoint | Method | Access | Description |
| :--- | :--- | :--- | :--- |
| `/api/health` | `GET` | Public | Health status, active mode/scenario, model readiness, auth policy flags |
| `/api/auth/login` | `POST` | Public (rate-limited) | Exchange username/password for signed bearer token |
| `/api/auth/me` | `GET` | Public | Inspect active auth mode and current caller role |
| `/api/alerts` | `GET` | Viewer | Paginated alerts with severity, sensor_id & search filters |
| `/api/alerts/{id}/status` | `PATCH` | Admin | Update triage status (`OPEN`, `ACKNOWLEDGED`, `FALSE_POSITIVE`, `RESOLVED`) |
| `/api/alerts` | `DELETE` | Admin | Clear all stored alerts and reset counters |
| `/api/allowlist` | `GET` / `POST` | Viewer / Admin | List or add trusted IP/port suppression rules |
| `/api/allowlist/{id}` | `DELETE` | Admin | Remove an allowlist suppression rule |
| `/api/ingest/events` | `POST` | Admin (rate-limited) | Ingest packet batches from remote sensors (`sensor_agent.py`) |
| `/api/capture/pcap` | `POST` | Admin (rate-limited) | Upload and replay `.pcap`/`.pcapng` traces through detection |
| `/api/models/retrain` | `POST` / `GET /status` | Admin / Viewer | Background retrain + hot-reload on uploaded/modern datasets |
| `/api/stats` | `GET` | Viewer | Current traffic snapshot and recent throughput history |
| `/api/metrics` | `GET` | Viewer | Trained RF, Isolation Forest, and 1D-CNN evaluation metrics |
| `/api/datasets` | `GET` | Viewer | Built-in NIDS dataset catalog and active training metrics |
| `/api/datasets/upload` | `POST` | Admin (rate-limited) | Validate and store a `.csv`/`.txt` dataset in `backend/ml/data/uploads/` |
| `/api/training/history` | `GET` | Viewer | Epoch checkpoints from the latest training run |
| `/api/system/profile` | `GET` | Viewer (redacted) / Admin | Live pipeline counters, queue depths, and host specs |
| `/api/simulate` | `POST` | Admin (rate-limited) | Start/stop synthetic bursts (`normal`, `syn_flood`, `port_scan`, `icmp_sweep`, `sqli`, `mixed`, `stop`) |
| `/api/capture/mode` | `POST` | Admin (rate-limited) | Switch between `live`, `idle`, and `simulator` modes |
| `/api/export/csv` | `GET` | Viewer (rate-limited) | Download formula-safe CSV of filtered alerts |
| `/ws/alerts` | `WebSocket` | Viewer | Real-time alert stream + 1-second traffic stats |
| `/ws/telemetry` | `WebSocket` | Viewer (`inject`: Admin) | Live 5-stage pipeline telemetry (`inject` triggers non-persistent test bursts) |

---

## Configuration Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NIDS_AUTH_ENABLED` | `false` (unless `NIDS_ADMIN_PASSWORD` is set) | Enforce bearer token auth & RBAC |
| `NIDS_ALLOW_PUBLIC_VIEWER` | `false` | Allow unauthenticated read-only viewing when auth is enabled |
| `NIDS_ADMIN_USERNAME` / `NIDS_ADMIN_PASSWORD` | `admin` / — | Admin credentials (required when `NIDS_AUTH_ENABLED=true`) |
| `NIDS_VIEWER_USERNAME` / `NIDS_VIEWER_PASSWORD` | `viewer` / — | Optional read-only viewer account credentials |
| `NIDS_JWT_SECRET` | Ephemeral random secret | Signing secret for HMAC-SHA256 tokens (set a persistent secret in production) |
| `NIDS_TOKEN_TTL_SECONDS` | `43200` | Bearer token lifetime in seconds |
| `NIDS_ALLOW_LIVE_CAPTURE` | `true` (`false` in Docker) | Enable/disable Scapy live NIC sniffing |
| `NIDS_ALLOWED_ORIGINS` | Localhost dev ports | Comma-separated CORS and WebSocket origin allowlist |
| `NIDS_TRUST_PROXY_HEADERS` | `false` (`true` in `.env.example`) | Use `X-Forwarded-For` for per-client rate limiting behind a proxy |
| `NIDS_RATE_LIMIT_ENABLED` | `true` | Enable sliding-window HTTP rate limiting |
| `NIDS_MAX_WS_CONNECTIONS` | `100` | Max concurrent WebSocket clients per channel |
| `NIDS_DB_URL` | Local SQLite (`backend/nids_sentinel.db`) | Async SQLAlchemy URL (`sqlite+aiosqlite:///...` or `postgresql+asyncpg://...`) |
| `NIDS_STAT_RETENTION_HOURS` | `72` | Retention window for 1-second `traffic_stats` rows (`0` disables pruning) |
| `NIDS_ALERT_RETENTION_DAYS` | `30` | Retention window for `alerts` rows (`0` disables pruning) |
| `NIDS_ALERT_WEBHOOK_URL` | — | Optional HTTP(S) webhook URL for `HIGH`/`CRITICAL` alerts |
| `NIDS_ALERT_WEBHOOK_MIN_SEVERITY` | `HIGH` | Minimum severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) for webhooks |
| `NIDS_WEB_HOST` / `NIDS_WEB_PORT` | `127.0.0.1` / `8081` | Bind host/port for [serve_web.py](app/serve_web.py) |
| `NIDS_API_ORIGIN` | `http://127.0.0.1:8005` | Internal backend URL probed by [serve_web.py](app/serve_web.py) |
| `NIDS_CSP_CONNECT_SRC` | `'self' ws: wss:` (+ local dev origins) | Browser Content-Security-Policy `connect-src` directive |
| `EXPO_PUBLIC_API_URL` | Auto-detected | Optional build-time API origin override for standalone web or native mobile builds |

---

## Testing & Verification

```bash
# Backend detection, API, auth, RBAC, rate-limit, and retention tests
pytest backend/tests

# Frontend TypeScript check
npm --prefix app run typecheck
```

---

## Operational Notes

- **Single Uvicorn Worker:** `NidsRuntime` holds active flow windows, deduplication caches, and WebSocket connection lists in memory—always run the backend with `--workers 1`.
- **Live Packet Capture Requirements:** Real NIC sniffing (`NIDS_ALLOW_LIVE_CAPTURE=true`) captures traffic on the **host running the backend** and requires a libpcap provider (Npcap on Windows, libpcap + `CAP_NET_RAW`/root on Linux). Hosted cloud deployments should keep `NIDS_ALLOW_LIVE_CAPTURE=false` and use simulator mode or forward traffic from an on-prem sensor.
- **Detection & Telemetry Scope:** The `Response / Firewall` pipeline node tracks flagged source IPs and `BLOCK` policy verdicts in telemetry; it does not modify host OS firewall rules (`iptables` / Windows Firewall).

---

## License

Licensed under the [MIT License](LICENSE).
