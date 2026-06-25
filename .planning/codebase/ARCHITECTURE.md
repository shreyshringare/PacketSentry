<!-- refreshed: 2026-06-25 -->
# Architecture

**Analysis Date:** 2026-06-25

## System Overview

```text
┌──────────────────────────────────────────────────────────────────────────┐
│                        INGESTION LAYER                                   │
│                                                                          │
│   Live NIC (Scapy)           PCAP Replay                CLI / FastAPI   │
│  `capture/live.py`          `capture/replay.py`         `cli.py` / WS   │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │  ParsedPacket (dataclass)
                                ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     DETECTION PIPELINE                                   │
│                  `capture/pipeline.py`                                   │
│                                                                          │
│  ┌─────────────────────────────────────────────────────────────────┐     │
│  │  GATE 1 — Deterministic Aho-Corasick (payload byte patterns)    │     │
│  │  `detection/aho_corasick.py` + `signatures/rules.yaml`         │     │
│  │                                                                  │     │
│  │  Match found → confidence=1.0 → alert_callback() → DONE        │     │
│  └────────────────────────────┬────────────────────────────────────┘     │
│                               │ No match                                 │
│                               ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐     │
│  │  FlowTracker  →  FeatureExtractor  →  FeaturePreprocessor       │     │
│  │  `features/flow_tracker.py`         `features/extractor.py`    │     │
│  │  Groups packets into flows (timeout=60s)                        │     │
│  │  Produces 23 NSL-KDD aligned float32 features                  │     │
│  └────────────────────────────┬────────────────────────────────────┘     │
│                               │  FlowFeatures (23-dim)                   │
│                               ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐     │
│  │  GATE 2 — Probabilistic 7-Model Ensemble                        │     │
│  │                                                                  │     │
│  │  XGBoost (0.22)  RandomForest (0.08)  IsolationForest (0.12)   │     │
│  │  TransformerAE (0.15)  GNN (0.15)  ZScore (0.08)               │     │
│  │  AhoCorasick slot (0.20) — always 0.0 here (Gate 1 handles it) │     │
│  │                          ↓                                       │     │
│  │             EnsembleArbiter.decide()                            │     │
│  │             Threshold: 0.50                                     │     │
│  └────────────────────────────┬────────────────────────────────────┘     │
│                               │  DecisionResult                          │
└───────────────────────────────┼──────────────────────────────────────────┘
                                │  is_alert=True
                                ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                        ALERT LAYER                                       │
│                                                                          │
│   AlertEngine (dedup, severity)       DuckDBAlertStore                  │
│   `alerts/engine.py`                  `alerts/store.py`                 │
│   `alerts/severity.py`                  data/alerts.duckdb              │
│                  │                                                       │
│                  └──── EmbeddingExtractor → ChromaStore                 │
│                         `storage/embedding.py`  `storage/vector_store.py`│
│                                                  data/chroma/            │
└──────────────────────────────┬───────────────────────────────────────────┘
                               │
               ┌───────────────┼───────────────┐
               ▼               ▼               ▼
         TUI Dashboard    FastAPI/WS      CLI stdout
         `tui/dashboard`  `backend/`     `--no-tui`
```

## Component Responsibilities

| Component | Responsibility | File |
|-----------|----------------|------|
| `DetectionPipeline` | End-to-end orchestrator; owns all component instances | `packetsentry/capture/pipeline.py` |
| `FlowTracker` | Groups `ParsedPacket` objects into bidirectional flows by 5-tuple; fires on timeout (60s) | `packetsentry/features/flow_tracker.py` |
| `FeatureExtractor` | Produces 23 NSL-KDD aligned features per completed flow; stateful sliding window for connection-behaviour features | `packetsentry/features/extractor.py` |
| `FeaturePreprocessor` | StandardScaler wrapper; online-fits after first 50 flows, then transforms | `packetsentry/features/preprocessor.py` |
| `AhoCorasick` | Trie + BFS failure function from scratch; no external library; searches accumulated flow payload buffer | `packetsentry/detection/aho_corasick.py` |
| `XGBoostDetector` | Supervised classifier trained on NSL-KDD; loads `models/xgb_nslkdd.json`; highest ensemble weight (0.22); provides SHAP feature attribution | `packetsentry/detection/xgboost_detector.py` |
| `RandomForestDetector` | Baseline supervised model; loads `models/rf_nslkdd.pkl` (if present); weight 0.08 | `packetsentry/detection/random_forest.py` |
| `IsolationForestDetector` | Unsupervised; self-trains on first N baseline flows; loads/saves `models/isolation_forest.pkl`; weight 0.12 | `packetsentry/detection/isolation_forest.py` |
| `TransformerAEDetector` | Multi-head self-attention autoencoder; self-trains on first 2000 flows; scores by reconstruction error; weight 0.15 | `packetsentry/detection/transformer_ae.py` |
| `GNNDetector` | GraphSAGE message passing from scratch (no PyG); dynamic IP graph; catches topology attacks (port scans, DDoS fan-out); weight 0.15 | `packetsentry/detection/gnn_detector.py` |
| `ZScoreDetector` | Welford online statistics per feature; self-trains continuously; weight 0.08 | `packetsentry/detection/zscore.py` |
| `EnsembleArbiter` | Confidence-weighted vote across 7 detector scores; threshold 0.50; FP feedback adjusts weights; re-normalises after every update | `packetsentry/detection/ensemble.py` |
| `AlertEngine` | Deduplicates alerts (60s cooldown per src/dst/port tuple); maps confidence → severity; routes to DuckDB and ChromaDB | `packetsentry/alerts/engine.py` |
| `DuckDBAlertStore` | Persists structured alert rows for REST queries; supports pagination, severity filter, per-IP aggregation | `packetsentry/alerts/store.py` |
| `ChromaStore` | Stores 64-dim attack embeddings for cosine similarity search; collection `attack_memory` | `packetsentry/storage/vector_store.py` |
| `EmbeddingExtractor` | Derives 64-dim embedding from `FlowFeatures` for vector storage | `packetsentry/storage/embedding.py` |
| `AlertExplainer` | SHAP `TreeExplainer` for XGBoost; produces `ExplanationResult` with top-k feature attributions | `packetsentry/detection/explainer.py` |
| TUI Dashboard | Textual app; `StatsBar`, scrolling flow log, colour-coded alert panel; capture runs in background thread | `packetsentry/tui/dashboard.py` |
| FastAPI Backend | REST + WebSocket server; mounts 7 routers; owns `WebSocketManager`; all singletons injected at startup | `packetsentry-web/backend/main.py` |
| `WebSocketManager` | Per-client `asyncio.Queue` (maxsize=100); broadcasts `packet_event`, `alert_event`, `stats_update`; drops slow clients | `packetsentry-web/backend/ws_manager.py` |

## Two-Gate Detection Design

### Gate 1 — Deterministic Aho-Corasick

- **Runs on:** Raw accumulated payload bytes per flow (stored in `DetectionPipeline._payload_buffer`, capped at 64 KB)
- **Signatures:** Loaded from `packetsentry/signatures/rules.yaml` (type: `payload_signature`); falls back to 10 hardcoded patterns (SQL injection, XSS, path traversal, `cmd.exe`, etc.)
- **Hit behaviour:** Returns `DecisionResult(confidence=1.0, scores={"aho_corasick": 1.0})`; short-circuits Gate 2 entirely; `alert_callback` is called with `features=None`
- **Miss behaviour:** Passes flow to Gate 2; `aho_corasick` score in the ensemble dict is set to `0.0`

### Gate 2 — Probabilistic ML Ensemble

- **Runs on:** Completed flows only (not every packet)
- **Preprocessor warmup:** `FeaturePreprocessor` online-fits once after 50 completed flows; before that, raw features are passed without scaling
- **Score aggregation:** Weighted sum across all 7 detector scores; clipped to `[0.0, 1.0]`
- **Decision boundary:** `confidence > 0.50` → `is_alert=True`
- **SHAP:** `XGBoostDetector` attaches `ExplanationResult` to every non-zero score; attached to `DecisionResult.explanation`

## 7-Model Ensemble

| Detector | Weight | Training | Model File | Self-Training |
|----------|--------|----------|------------|---------------|
| `aho_corasick` | 0.20 | N/A (rule-based) | `signatures/rules.yaml` | No |
| `xgboost` | 0.22 | Pre-trained on NSL-KDD (Optuna + SMOTE) | `models/xgb_nslkdd.json` | No |
| `gnn_detector` | 0.15 | Unsupervised graph autoencoder | None (in-memory) | Yes — online |
| `transformer_ae` | 0.15 | Self-supervised on first 2000 flows | None (in-memory) | Yes — warmup |
| `isolation_forest` | 0.12 | Unsupervised on baseline traffic | `models/isolation_forest.pkl` | Yes — warmup |
| `random_forest` | 0.08 | Pre-trained on NSL-KDD | `models/rf_nslkdd.pkl` (optional) | No |
| `zscore` | 0.08 | Welford online statistics | `models/zscore.pkl` (optional) | Yes — continuous |

**Weight feedback:** `EnsembleArbiter.feedback(detector, was_false_positive)` adjusts weights. FPs pull weight toward `initial * (1 - fp_rate)`. TPs nudge weight back at `_RECOVERY_RATE=0.05`. Weights are renormalised after every call. Minimum weight floor: `_MIN_WEIGHT=0.01`.

**Graceful degradation:** All detectors return `0.0` (not crash) when model file is absent or during warmup. The ensemble still fires on remaining detectors.

## Data Flow: Packet → Alert

```
1. Raw bytes arrive (Scapy on NIC, or scapy.rdpcap for PCAP)
   `capture/live.py` or `capture/replay.py`

2. Dissector layer parses Ethernet → IP → TCP/UDP → DNS
   `dissector/ethernet.py`, `dissector/ip.py`, `dissector/tcp.py`,
   `dissector/udp.py`, `dissector/dns.py`
   → ParsedPacket(timestamp, src_ip, dst_ip, src_port, dst_port,
                  protocol, length, flags, payload, dns_query)

3. DetectionPipeline.ingest(packet)
   - Accumulates payload in _payload_buffer[flow_key] (cap 64KB)
   - Calls FlowTracker.add_packet(packet)
   - Returns None until flow completes (timeout or FIN/RST)

4. On flow completion → _process_flow(flow):

   Gate 1: AhoCorasick.search(payload)
     → Hit: DecisionResult(confidence=1.0) → alert_callback() → return

   Gate 2: FeatureExtractor.extract(flow)
     → FlowFeatures (23 float32 values)
     → FeaturePreprocessor.transform(features)
     → 7 detector scores (each 0.0–1.0)
     → EnsembleArbiter.decide(scores)
     → DecisionResult(is_alert, confidence, scores, explanation)

5. is_alert=True → alert_callback(result, features, src_ip, dst_ip, dst_port)

   CLI path:    AlertEngine.process() → DuckDBAlertStore.insert_alert()
                                     → ChromaStore.store_alert()

   Web path:    DuckDBAlertStore.insert_alert()
                WebSocketManager.broadcast(alert_event) → WS clients
```

## Web Backend Architecture

**Entry point:** `packetsentry-web/backend/main.py`
**Server:** FastAPI + Uvicorn, CORS for `localhost:5173` and `localhost:3000`
**Rate limiting:** SlowAPI (per-IP)
**Logging:** JSON structured via `python-json-logger`

### Startup Sequence

All singletons are created in `@app.on_event("startup")`:
1. `DuckDBAlertStore` (path from `DUCKDB_PATH` env or `data/alerts.duckdb`)
2. `EnsembleArbiter` (standalone, for FP feedback endpoint)
3. `ChromaStore` (path from `CHROMA_PATH` env or `data/chroma`)
4. `DetectionPipeline` with `_alert_callback` that stores to DuckDB and broadcasts to WebSocket
5. Inject into routers via `set_dependencies()` calls

### REST Routers

| Router | Prefix | Key Endpoints |
|--------|--------|---------------|
| `routers/auth.py` | `/api/auth` | `POST /login` → JWT token |
| `routers/alerts.py` | `/api/alerts` | `GET /` (paginated), `GET /:id`, `POST /:id/false_positive` |
| `routers/capture.py` | `/api/capture` | `POST /start`, `POST /stop` (admin only) |
| `routers/stats.py` | `/api` | `GET /stats`, `GET /flows/active`, `GET /similar/:id`, `GET /clusters` |
| `routers/simulate.py` | `/api/simulate` | Inject synthetic attack events |
| `routers/demo.py` | `/api/demo` | Demo mode endpoints |
| `routers/admin.py` | `/api/admin` | Admin operations |

**Dependency injection pattern:** Each router has a module-level `_store`, `_pipeline`, etc., populated by `set_dependencies()` called from `startup()`. Auth dependency uses `dependencies.py` (`get_current_user`, `require_admin`).

### WebSocket Hub

- **Endpoint:** `GET /ws` (upgraded to WebSocket)
- **Manager:** `WebSocketManager` — per-client `asyncio.Queue(maxsize=100)`
- **Events:** `packet_event`, `alert_event`, `stats_update`, `flow_update`, `pong`
- **Slow client policy:** Queue full → client disconnected immediately

## CLI vs Web Backend Separation

The `packetsentry` Python package is a standalone library. The web backend is a separate application that imports from it.

**CLI** (`packetsentry/cli.py` via `packetsentry/__main__.py`):
- Uses `DetectionPipeline` directly
- Writes to stdout or launches TUI
- `packetsentry live` — starts capture with Textual TUI or `--no-tui` JSON
- `packetsentry replay` — PCAP file through pipeline
- `packetsentry alerts` — queries DuckDB, prints table
- `packetsentry serve` — launches `uvicorn main:app` from the web backend directory
- `packetsentry explain` / `similar` / `clusters` — queries DuckDB + ChromaDB

**Web backend** (`packetsentry-web/backend/`):
- Independent FastAPI process
- Imports `packetsentry.*` (sys.path manipulation in startup)
- Adds auth (JWT), rate limiting, WebSocket broadcast
- Manages capture lifecycle via REST (`POST /api/capture/start`)
- Frontend (`packetsentry-web/frontend/`) is a React/TypeScript SPA built with Vite

## Storage Layer

### DuckDB (`alerts/store.py`)

- **File:** `data/alerts.duckdb` (configurable via `DUCKDB_PATH`)
- **Schema:** Single `alerts` table: `alert_id VARCHAR PK, timestamp TIMESTAMP, src_ip, dst_ip, dst_port INTEGER, confidence DOUBLE, severity VARCHAR, shap_explanation VARCHAR`
- **Use:** Paginated alert list, per-IP aggregation, single alert fetch, severity filtering
- **Library:** `duckdb` (analytical SQL, no migration framework)

### ChromaDB (`storage/vector_store.py`)

- **Directory:** `data/chroma/` (configurable via `CHROMA_PATH`)
- **Collection:** `attack_memory` with `hnsw:space=cosine`
- **Embedding:** 64-dim float32 vectors from `EmbeddingExtractor`
- **Use:** Similarity search (`/api/similar/:id`), cluster analysis (`/api/clusters`)

## Error Handling

**Strategy:** Fail-open. No detector crash can halt the pipeline.

- All detectors return `0.0` when model file absent or during warmup (never raise)
- `DuckDBAlertStore` catches all exceptions and logs; returns empty list on query failure
- `WebSocketManager` catches send failures per-client and disconnects that client only
- `DetectionPipeline.ingest()` will propagate unexpected exceptions — caller (live/replay) should wrap in try/except

## Architectural Constraints

- **Threading:** TUI runs in main thread; capture runs in `threading.Thread` (background worker). Web backend is single-process asyncio — capture task runs as `asyncio.Task`
- **Global state:** `DetectionPipeline` owns all ML model instances as instance variables (not module-level). Web backend has module-level `_pipeline`, `_store`, etc. per router (populated at startup)
- **Scapy dependency:** Only `capture/live.py` and `capture/replay.py` import Scapy. All downstream modules (`FlowTracker`, detectors) receive `ParsedPacket` — testable without Scapy
- **No circular imports:** Dissectors → ParsedPacket → FlowTracker → Features → Detectors → Ensemble → Alerts. One-way dependency chain
- **GNN constraint:** `gnn_detector.py` uses raw PyTorch tensors only. PyTorch Geometric is explicitly forbidden

## Anti-Patterns

### Calling `ingest()` and expecting an alert every call

**What happens:** Callers might check `result.is_alert` on every `ingest()` return.
**Why it's wrong:** `ingest()` returns `None` for the vast majority of packets (only returns on flow completion). Callers must handle `None`.
**Do this instead:** `result = pipeline.ingest(pkt); if result and result.is_alert: ...`

### Reading `.env` contents or hardcoding paths

**What happens:** Model paths like `models/xgb_nslkdd.json` are relative to CWD.
**Why it's wrong:** Web backend does `os.chdir(...)` at startup; CLI and tests run from repo root. Hardcoded relative paths break in different invocation contexts.
**Do this instead:** Resolve paths relative to `__file__` as done in `pipeline.py` (`Path(__file__).parent.parent.parent / "models"`).

---

*Architecture analysis: 2026-06-25*
