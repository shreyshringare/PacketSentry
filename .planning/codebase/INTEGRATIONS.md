# External Integrations

**Analysis Date:** 2026-06-25

## APIs & External Services

**No third-party cloud APIs are used.** All computation is local/self-hosted.

**Rate Limiting (self-contained):**
- slowapi (`packetsentry-web/backend/routers/auth.py`) — `POST /auth/login` limited to 5/minute, `GET /auth/demo-token` limited to 30/minute per remote IP

## Data Storage

**Structured Alert Store:**
- DuckDB >=0.10.0 — local embedded analytical database
  - File: `data/alerts.duckdb` (configurable via `DUCKDB_PATH` env var)
  - Client: `duckdb.connect()` in `packetsentry/alerts/store.py` (`DuckDBAlertStore`)
  - Schema: `alerts` table with columns `alert_id`, `timestamp`, `src_ip`, `dst_ip`, `dst_port`, `confidence`, `severity`, `shap_explanation`
  - Operations: insert on every alert, recent-alerts query (DESC timestamp), IP-aggregated stats, single-alert lookup

**Vector / Embedding Store:**
- ChromaDB >=0.4.0 — local vector database for attack memory
  - Directory: `data/chroma/` (configurable via `CHROMA_PATH` env var)
  - Client: `chromadb.PersistentClient` in `packetsentry/storage/vector_store.py` (`ChromaStore`)
  - Collection: `attack_memory` with cosine distance (`hnsw:space: cosine`)
  - Embedding dimension: 64-dim normalized numpy arrays
  - Operations: `store_alert()`, `get_embedding()`, `find_similar()` (top-k cosine search)
  - Queried via REST at `GET /api/similar/{alert_id}` (`packetsentry-web/backend/routers/stats.py`)

**Model Files (filesystem):**
- Directory: `models/` — serialized ML models persisted with joblib
  - XGBoost model: loaded by `packetsentry/detection/xgboost_detector.py`
  - RandomForest model: loaded by `packetsentry/detection/random_forest.py`
  - IsolationForest, SHAP explainer: loaded from `models/` at detector init
  - Transformer AE weights: `packetsentry/detection/transformer_ae.py` (PyTorch state dict)

**File Storage:**
- Local filesystem only — no cloud blob storage
- PCAP files: read from arbitrary paths via `packetsentry/capture/replay.py`
- Signature patterns: `signatures/` directory, loaded via `pyyaml`

**Caching:**
- None — no Redis or in-process cache layer

## Authentication & Identity

**Auth Provider:** Custom (no OAuth / external IdP)

**Implementation:**
- JWT (HS256) via `python-jose` — signed with `PACKETSENTRY_SECRET_KEY` env var
- Token TTL: 24 hours (`packetsentry-web/backend/auth.py`: `ACCESS_TOKEN_EXPIRE_HOURS = 24`)
- Password hashing: bcrypt via `passlib` (`hash_password` / `verify_password` in `auth.py`)
- Admin password: set from `PACKETSENTRY_ADMIN_PASSWORD` env var at startup (`main.py` → `auth_router.set_admin_password()`)
- Two roles: `admin` (full access — capture start/stop, alert management) and `demo` (read-only, no password required)
- Demo tokens: issued freely at `GET /auth/demo-token`, role `demo`, stored ephemerally in browser (Zustand `persist` excludes demo sessions)
- Admin tokens: persisted in `localStorage` under key `packetsentry-auth-v2` (Zustand persist middleware, `packetsentry-web/frontend/src/store/authStore.ts`)
- Token passed as `Authorization: Bearer <token>` header from frontend (`packetsentry-web/frontend/src/api/client.ts`)
- Backend dependency: `require_admin` guard in `packetsentry-web/backend/dependencies.py` for write endpoints

**CORS:**
- Configured in `main.py` via `CORSMiddleware`
- Allowed origins: `CORS_ORIGINS` env var (default: `http://localhost:5173,http://localhost:3000`)
- Allowed methods: GET, POST, OPTIONS only
- Allowed headers: Authorization, Content-Type

**Audit Logging:**
- `packetsentry-web/backend/audit.py` — `log_event()` called on login success/failure and demo token issuance
- Structured JSON output via `python-json-logger` to stdout

## Data Sources

**Live Network Capture:**
- Scapy `AsyncSniffer` — captures raw packets from a named network interface
- Entry: `POST /api/capture/start { interface, bpf_filter }` → `packetsentry-web/backend/routers/capture.py`
- Processing: packet → `packetsentry/dissector/ethernet.py` → `DetectionPipeline.ingest()` (`packetsentry/capture/pipeline.py`)
- Requires: `NET_ADMIN` + `NET_RAW` Linux capabilities, or root; `libpcap-dev` system package
- BPF filter: optional Berkeley Packet Filter string forwarded to `AsyncSniffer`

**PCAP Replay:**
- Scapy PCAP reader — offline replay of `.pcap` files
- Entry: CLI `packetsentry replay <path>` (`packetsentry/cli.py`) or direct module use
- Implementation: `packetsentry/capture/replay.py`
- No special privileges required for replay

**NSL-KDD Dataset (training only):**
- Used in `scripts/train_xgboost.py` for supervised training with SMOTE + Optuna
- Read via pandas from `data/` directory
- Not used at runtime — models are pre-trained and loaded from `models/`

## Internal Service Communication

**Frontend ↔ Backend: REST (HTTP/JSON)**
- Base URL: `VITE_API_URL` env var (default `http://localhost:8000`)
- Client: `packetsentry-web/frontend/src/api/client.ts` — thin `apiFetch` wrapper with JWT header injection and 401 auto-logout
- Data fetching: TanStack React Query ^5 for caching, background refetch, loading/error states
- Endpoints consumed by frontend:
  - `POST /auth/login` — admin login
  - `GET /auth/demo-token` — demo access
  - `GET /auth/me` — current user
  - `GET /api/alerts` — paginated alert list (real or `/api/demo/alerts`)
  - `GET /api/alerts/{id}` — alert detail
  - `POST /api/alerts/{id}/false_positive` — mark false positive
  - `GET /api/stats` — pipeline stats (or `/api/demo/stats`)
  - `POST /api/capture/start` — start live capture (admin only)
  - `POST /api/capture/stop` — stop capture (admin only)
  - `GET /api/flows/active` — top flows by score
  - `GET /api/similar/{alert_id}?top=5` — ChromaDB similarity query
  - `POST /api/simulate` — burst simulate alerts
  - `POST /api/simulate/start` — start continuous simulation
  - `POST /api/simulate/stop` — stop simulation
  - `GET /api/simulate/status` — simulation running state
  - `GET /api/simulate/attack-types` — available attack type labels

**Frontend ↔ Backend: WebSocket**
- Endpoint: `ws://[host]/ws` (`main.py` `@app.websocket("/ws")`)
- Manager: `packetsentry-web/backend/ws_manager.py` (`WebSocketManager`)
- Protocol: JSON text frames, keepalive via `ping` → `{"type":"pong"}`
- Client: `packetsentry-web/frontend/src/hooks/useWebSocket.ts`
- Event types pushed by backend:
  - `alert_event` — new intrusion alert with SHAP attribution, detectors, confidence
  - `stats_update` — packets/sec, active flows, ensemble confidence, alert count
  - `packet_event` — per-packet metadata (src/dst, proto, length, flags, flow score)
  - `flow_update` — updated active flow list
- Backpressure: per-client asyncio Queue (maxsize=100); slow clients are dropped

**Backend ↔ Core Engine (in-process):**
- FastAPI backend imports and instantiates `packetsentry.*` modules directly at startup (no IPC)
- Singletons created in `main.py` `startup()`: `DetectionPipeline`, `DuckDBAlertStore`, `EnsembleArbiter`, `ChromaStore`
- Injected into routers via `set_dependencies()` pattern (module-level globals per router)
- Alert callback: synchronous Python callback passed to `DetectionPipeline`; wraps `asyncio.create_task()` for WebSocket broadcast

## Monitoring & Observability

**Error Tracking:** None — no Sentry or external error tracking

**Logs:**
- Structured JSON to stdout via `python-json-logger` (configured in `main.py` `_configure_logging()`)
- Fields: `ts`, `logger`, `level`, `message`, plus arbitrary `extra` dict
- Backend log file: `packetsentry-web/backend/backend.log` (likely redirected stdout in dev)

**Health Check:**
- `GET /health` — no auth required; returns `{ status, uptime_seconds, db }` where `db` is `"ok"` or `"error"` based on DuckDB connectivity
- Used by Railway deploy healthcheck (`railway.toml`: `healthcheckPath = "/health"`)

## CI/CD & Deployment

**Hosting:**
- Backend: Railway (`railway.toml`) — Dockerfile build from `packetsentry-web/backend/Dockerfile`; Nixpacks also supported (`packetsentry-web/backend/nixpacks.toml` uses Python 3.11 + libpcap)
- Frontend: Vercel (`packetsentry-web/frontend/vercel.json`) or Nginx container (`packetsentry-web/frontend/nginx.conf`)
- CLI: Docker (`Dockerfile` at project root, `docker-compose.yml`)

**CI Pipeline:** Not detected (no `.github/workflows/` or similar)

**Containerization:**
- CLI Dockerfile (`Dockerfile`): `python:3.12-slim` + `libpcap-dev`, installs packetsentry via `pip install -e .`
- Backend Dockerfile (`packetsentry-web/backend/Dockerfile`): separate image for web service
- `docker-compose.yml` (root): two services — `cli` (PCAP replay) and `cli-live` (host network, `NET_ADMIN` cap)
- `packetsentry-web/docker-compose.yml`: separate compose for web stack

## Webhooks & Callbacks

**Incoming:** None — no webhook receivers

**Outgoing:** None — no outbound webhooks

---

*Integration audit: 2026-06-25*
