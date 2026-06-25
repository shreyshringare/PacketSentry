# Technology Stack

**Analysis Date:** 2026-06-25

## Languages

**Primary:**
- Python 3.12 — core NIDS engine, CLI, backend API (`pyproject.toml`: `requires-python = ">=3.12"`, Docker: `python:3.12-slim`)
- TypeScript ~6.0.2 — React frontend (`packetsentry-web/frontend/tsconfig.json`, `package.json`)

**Secondary:**
- CSS (Tailwind 3.4.19) — frontend styling

## Runtime

**Environment:**
- Python 3.12 (CPython) — backend + ML engine
- Node.js (latest LTS implied by Vite 8) — frontend build only

**Package Manager:**
- pip / hatchling — Python packages (`pyproject.toml`)
- npm — frontend (`packetsentry-web/frontend/package-lock.json` present)

**Lockfile:**
- `package-lock.json` present for frontend
- No pip lockfile (no `requirements.lock` or `poetry.lock`)

## Frameworks

**Core — Backend API:**
- FastAPI >=0.111.0 — REST + WebSocket API (`packetsentry-web/backend/main.py`)
- Uvicorn >=0.29.0 (standard extras) — ASGI server

**Core — Frontend:**
- React ^19.2.6 — UI framework (`packetsentry-web/frontend/src/main.tsx`)
- Vite ^8.0.12 — dev server and build tool (`packetsentry-web/frontend/vite.config.ts`)

**CLI:**
- Typer >=0.12.0 — CLI framework (`packetsentry/cli.py`, entrypoint: `packetsentry = "packetsentry.cli:app"`)

**TUI:**
- Textual >=0.52.0 — terminal UI dashboard (`packetsentry/tui/`)
- Rich >=13.7.0 — terminal rendering used by Textual and logging

**Testing:**
- pytest — test runner (`pyproject.toml`: `testpaths = ["tests"]`)
- pytest-cov — coverage reporting (`addopts = "--cov=packetsentry --cov-report=term-missing"`)

**Build/Dev:**
- hatchling — Python build backend (`pyproject.toml` `[build-system]`)
- ruff — linter + formatter, line-length 88, target py312 (`ruff.toml`, `pyproject.toml [tool.ruff]`)
- ESLint ^10.3.0 — frontend linting (`packetsentry-web/frontend/eslint.config.js`)
- eslint-plugin-react-hooks ^7.1.1 — React hooks lint rules
- eslint-plugin-react-refresh ^0.5.2 — HMR-safe component lint

## Key Dependencies

**ML / Detection:**
- `xgboost>=2.0.0` — primary supervised classifier; SHAP-native TreeExplainer
- `shap>=0.44.0` — feature attribution on every alert; used in `packetsentry/detection/explainer.py`
- `scikit-learn>=1.4.0` — IsolationForest, RandomForest, preprocessing utilities
- `torch>=2.2.0` — Transformer Autoencoder multi-head self-attention (`packetsentry/detection/transformer_ae.py`)
- `imbalanced-learn>=0.12.0` — SMOTE class balancing in training pipeline (`scripts/train_xgboost.py`)
- `optuna>=3.5.0` — Bayesian hyperparameter optimisation for XGBoost training

**Data / Features:**
- `numpy>=1.26.0` — array ops throughout features + detection
- `pandas>=2.2.0` — DuckDB `.df()` conversion, NSL-KDD data loading
- `scapy>=2.5.0` — live packet capture (`AsyncSniffer`) + PCAP replay; requires `libpcap-dev`
- `joblib>=1.3.0` — model serialization (`.joblib` files under `models/`)

**Storage:**
- `duckdb>=0.10.0` — structured alert persistence (`packetsentry/alerts/store.py` → `data/alerts.duckdb`)
- `chromadb>=0.4.0` — vector store for attack embeddings (`packetsentry/storage/vector_store.py` → `data/chroma/`)

**Visualization (training / analysis):**
- `matplotlib>=3.8.0` — training result plots
- `seaborn>=0.13.0` — heatmaps, confusion matrices
- `umap-learn>=0.5.6` — dimensionality reduction for embedding visualization

**Config:**
- `pyyaml>=6.0.1` — YAML signature and config loading

**Backend API:**
- `python-multipart>=0.0.9` — form body parsing
- `websockets>=12.0` — WebSocket support for FastAPI
- `python-jose[cryptography]>=3.3.0` — JWT signing/verification (`packetsentry-web/backend/auth.py`)
- `passlib[bcrypt]>=1.7.4` — bcrypt password hashing
- `slowapi>=0.1.9` — rate limiting (5/min on login, 30/min on demo token)
- `python-json-logger>=2.0.7` — structured JSON log output

**Frontend (production):**
- `@tanstack/react-query ^5.100.11` — server-state data fetching + caching
- `zustand ^5.0.13` — client-state (auth, capture, UI) with `persist` middleware
- `recharts ^3.8.1` — throughput and severity charts
- `react-window ^2.2.7` — virtualized alert list for large datasets
- `lucide-react ^1.16.0` — icon library
- `tailwindcss ^3.4.19` — utility-first CSS

## Configuration

**Environment Variables (backend):**
- `PACKETSENTRY_SECRET_KEY` — JWT signing secret (default: `dev-secret-change-in-production`)
- `PACKETSENTRY_ADMIN_PASSWORD` — admin login password (default: `admin`)
- `DUCKDB_PATH` — path to alerts database (default: `data/alerts.duckdb`)
- `CHROMA_PATH` — path to ChromaDB persist directory (default: `data/chroma`)
- `CORS_ORIGINS` — comma-separated allowed origins (default: `http://localhost:5173,http://localhost:3000`)
- `ENVIRONMENT` — logged at startup (default: `dev`)
- `PORT` — Uvicorn bind port (Railway/Nixpacks)

**Environment Variables (frontend):**
- `VITE_API_URL` — backend base URL (default: `http://localhost:8000`)

**Build Config Files:**
- `pyproject.toml` — Python project metadata, deps, pytest, ruff
- `ruff.toml` — ruff lint rules
- `packetsentry-web/frontend/vite.config.ts` — Vite build config
- `packetsentry-web/frontend/tsconfig.json`, `tsconfig.app.json`, `tsconfig.node.json` — TS configs
- `packetsentry-web/frontend/tailwind.config.js` — Tailwind config
- `packetsentry-web/frontend/postcss.config.js` — PostCSS config

## Platform Requirements

**Development:**
- Python 3.12+
- `libpcap-dev` (system package) for Scapy raw socket capture
- Node.js (for frontend dev)
- `NET_ADMIN` + `NET_RAW` capabilities for live capture (or run as root)

**Production:**
- Docker: `python:3.12-slim` + `libpcap-dev` (`Dockerfile`)
- Railway: Nixpacks via `railway.toml` (`packetsentry-web/backend/Dockerfile`)
- Frontend: Vercel (`packetsentry-web/frontend/vercel.json` present) or Nginx (`nginx.conf` present)
- Live capture in Docker requires `--network host` + `--cap-add NET_ADMIN`

---

*Stack analysis: 2026-06-25*
