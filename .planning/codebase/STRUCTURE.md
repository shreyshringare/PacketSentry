# STRUCTURE.md — PacketSentry Directory & Module Map

## Top-Level Layout

```
PacketSentry/
├── packetsentry/              # Core Python package (CLI + ML pipeline)
├── packetsentry-web/          # Web app (FastAPI backend + React frontend)
│   ├── backend/               # FastAPI service
│   └── frontend/              # React + Vite SPA
├── tests/                     # Pytest suite (294 tests)
├── scripts/                   # Training and utility scripts
├── models/                    # Trained model artifacts
├── data/                      # (not committed) NSL-KDD dataset
├── docs/                      # Documentation
├── .planning/                 # GSD planning artifacts
├── pyproject.toml             # Package config, pytest config, ruff config
├── railway.toml               # Railway deployment config (Docker build)
└── ARCHITECTURE.md            # High-level architecture reference
```

---

## `packetsentry/` — Core Package

```
packetsentry/
├── __init__.py
├── cli.py                     # Typer CLI entrypoint (9 commands)
│
├── capture/                   # Packet ingestion and pipeline
│   ├── __init__.py
│   ├── live.py                # Scapy sniff → ParsedPacket, scapy_to_parsed()
│   ├── pipeline.py            # DetectionPipeline orchestrator (Gate 1 + Gate 2)
│   └── replay.py              # PcapReader PCAP replay, replay_pcap()
│
├── detection/                 # All 7 detectors + ensemble
│   ├── __init__.py
│   ├── aho_corasick.py        # From-scratch Trie + BFS failure function (NO external lib)
│   ├── ensemble.py            # EnsembleArbiter: weighted vote, 0.50 threshold, feedback
│   ├── explainer.py           # AlertExplainer: SHAP TreeExplainer, FEATURE_NAMES (23)
│   ├── gnn_detector.py        # GNNDetector: from-scratch GraphSAGE (NO PyG)
│   ├── isolation_forest.py    # IsolationForestDetector: self-trains on first 500 flows
│   ├── random_forest.py       # RandomForestDetector: loads rf_nslkdd.pkl + scaler.pkl
│   ├── transformer_ae.py      # TransformerAE: multi-head self-attention autoencoder
│   ├── xgboost_detector.py    # XGBoostDetector: loads xgb_nslkdd.json, SHAP-native
│   └── zscore.py              # ZScoreDetector: Welford online statistics
│
├── features/                  # Packet → flow → feature vector
│   ├── __init__.py
│   ├── extractor.py           # FeatureExtractor, FlowFeatures dataclass, to_vector() → (23,)
│   ├── flow_tracker.py        # FlowTracker, ParsedPacket, Flow, make_flow_key()
│   └── preprocessor.py        # FeaturePreprocessor: StandardScaler, joblib save/load
│
├── alerts/                    # Alert lifecycle
│   ├── __init__.py
│   ├── engine.py              # AlertEngine: DuckDB write + ChromaDB embed
│   ├── severity.py            # confidence_to_severity(): CRITICAL/HIGH/MEDIUM/LOW/INFO
│   └── store.py               # AlertStore: DuckDB queries, pagination, severity filter
│
├── dissectors.py              # Protocol dissectors: Ethernet → IP → TCP/UDP/DNS
│
├── storage/                   # Vector store
│   ├── __init__.py
│   ├── embedding.py           # EmbeddingExtractor: flow → ChromaDB-ready vector
│   └── vector_store.py        # VectorStore: ChromaDB wrapper, similarity search
│
└── tui/                       # Textual TUI dashboard
    ├── __init__.py
    └── dashboard.py           # PacketSentryApp: live metrics, alert table, charts
```

---

## `packetsentry-web/` — Web Application

```
packetsentry-web/
├── docker-compose.yml         # Local dev: backend + (optional) frontend
│
├── backend/                   # FastAPI service
│   ├── main.py                # App factory: CORS, rate limiting, router mounts, startup
│   ├── auth.py                # JWT auth: issue/verify tokens
│   ├── audit.py               # Audit log: DuckDB-backed action trail
│   ├── dependencies.py        # FastAPI dependency injection helpers
│   ├── ws_manager.py          # WebSocketManager: broadcast hub for live alerts
│   ├── Dockerfile             # Production image
│   ├── nixpacks.toml          # Railway Nixpacks config
│   ├── Procfile               # `uvicorn main:app --host 0.0.0.0 --port 8000`
│   ├── requirements.txt       # Backend deps (separate from pyproject.toml)
│   ├── data/
│   │   ├── alerts.duckdb      # Alert persistence (committed with demo data)
│   │   ├── audit.duckdb       # Audit log persistence
│   │   ├── chroma/            # ChromaDB SQLite vector store
│   │   └── demo_alerts.json   # Seed data for demo mode
│   ├── routers/
│   │   ├── admin.py           # Admin endpoints (user management, audit log)
│   │   ├── alerts.py          # GET /api/alerts, GET /api/alerts/:id
│   │   ├── auth.py            # POST /api/auth/login, /api/auth/refresh
│   │   ├── capture.py         # POST /api/capture/start|stop, pipeline wiring
│   │   ├── demo.py            # GET /api/demo/alerts (demo mode seed data)
│   │   ├── simulate.py        # POST /api/simulate (inject synthetic alerts)
│   │   └── stats.py           # GET /api/stats (pipeline counters)
│   └── tests/
│       ├── test_alerts_router.py
│       ├── test_auth.py
│       └── test_ws_manager.py
│
└── frontend/                  # React + Vite SPA
    ├── src/
    │   ├── api/
    │   │   └── client.ts      # fetch wrapper; VITE_API_URL env var
    │   ├── hooks/
    │   │   └── useWebSocket.ts # WebSocket client; VITE_WS_URL env var
    │   ├── screens/
    │   │   └── Settings.tsx   # ⚠ hardcodes http://localhost:8000 at line 45
    │   ├── App.tsx            # Router, QueryClient, auth hydration gate
    │   └── ...
    ├── dist/                  # Built output (committed)
    ├── .env                   # VITE_API_URL for local dev
    ├── .env.local             # Local overrides
    ├── nginx.conf             # Nginx config for containerised frontend
    └── Dockerfile             # Production image
```

---

## `models/` — Model Artifacts

```
models/
├── xgb_nslkdd.json            # XGBoost native format (safe, not pickle)
├── xgb_metadata.json          # Training metrics, feature names, hyperparams
├── isolation_forest.pkl       # IsolationForest — joblib/pickle ⚠
├── preprocessor.pkl           # FeaturePreprocessor (StandardScaler) — joblib/pickle ⚠
├── scaler.pkl                 # Standalone scaler for RandomForest — joblib/pickle ⚠
└── zscore.pkl                 # ZScore Welford state — joblib/pickle ⚠
```

**Missing**: `rf_nslkdd.pkl` — RandomForestDetector logs WARNING and returns 0.0 until present.

---

## `scripts/` — Training & Utilities

```
scripts/
├── train_xgboost.py           # XGBoost: Optuna + SMOTE + StratifiedKFold on NSL-KDD
├── train_rf.py                # RandomForest: NSL-KDD training → rf_nslkdd.pkl
├── train_cicids2017.py        # Alternative: CICIDS2017 dataset training
├── evaluate_all.py            # Evaluation harness over NSL-KDD test set
├── generate_demo_pcap.py      # Generate synthetic attack PCAP for demo
└── tui_screenshot.py          # (untracked) TUI screenshot utility
```

---

## `tests/` — Test Suite

19 test files, 294 tests. See `TESTING.md` for full breakdown.

```
tests/
├── test_aho_corasick.py       # 33 tests — from-scratch AC matcher
├── test_dissector.py          # 40 tests — protocol dissectors
├── test_flow_tracker.py       # 28 tests — FlowTracker + ParsedPacket
├── test_extractor.py          # 25 tests — feature extraction + to_vector()
├── test_xgboost_detector.py   # 22 tests
├── test_ensemble.py           # 19 tests
├── test_gnn_detector.py       # 18 tests
├── test_tui.py                # 14 tests
├── test_api_routers.py        # 14 tests
├── test_transformer_ae.py     # 13 tests
└── ...                        # (see TESTING.md)
```

---

## Entry Points

| Entry point | How to invoke |
|---|---|
| CLI | `packetsentry <command>` (installed via pyproject.toml scripts) |
| Web backend | `uvicorn packetsentry-web/backend/main:app --port 8000` |
| TUI | `packetsentry live` (spawns Textual app) |
| Training | `python scripts/train_xgboost.py --dataset data/nslkdd/ --output models/` |
| Evaluation | `python scripts/evaluate_all.py` |

---

## Where to Add New Code

| Thing to add | Where |
|---|---|
| New detector | `packetsentry/detection/<name>.py` implementing `score(FlowFeatures) → float`; register in `capture/pipeline.py` and `detection/ensemble.py` weights dict |
| New CLI command | `packetsentry/cli.py` — new `@app.command()` |
| New API route | `packetsentry-web/backend/routers/<name>.py`; mount in `main.py` |
| New feature | `packetsentry/features/extractor.py` — add field to `FlowFeatures`, update `to_vector()`, update `FEATURE_NAMES` in `explainer.py`, retrain models |
| New alert severity | `packetsentry/alerts/severity.py` — update `_THRESHOLDS` list |
