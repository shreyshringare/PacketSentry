

<h1 align="center">🛡️ PacketSentry</h1>

<p align="center">
  <strong>AI-Powered Network Intrusion Detection System — Built From Scratch</strong>
</p>

<p align="center">
  <em>7-model ML ensemble · From-scratch Aho-Corasick & GraphSAGE GNN · SHAP-explainable alerts · Real-time TUI dashboard</em>
</p>

<p align="center">
  <a href="#-quick-start"><img src="https://img.shields.io/badge/python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"></a>
  <a href="#-test-suite"><img src="https://img.shields.io/badge/tests-297%20passing-00C853?style=for-the-badge&logo=pytest&logoColor=white" alt="Tests"></a>
  <a href="#-7-model-ensemble"><img src="https://img.shields.io/badge/ensemble-7%20models-FF6F00?style=for-the-badge&logo=tensorflow&logoColor=white" alt="Models"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License"></a>
  <a href="#-code-coverage"><img src="https://img.shields.io/badge/coverage-70%25-yellow?style=for-the-badge" alt="Coverage"></a>
</p>

---

> **30-second read:** PacketSentry is a network intrusion detection system (NIDS) that routes every packet through two gates:
> - **Gate 1 (deterministic):** Aho-Corasick multi-pattern matching — built from scratch, no libraries, O(n) on payload size
> - **Gate 2 (probabilistic):** 7 ML models vote, weighted ensemble decides. XGBoost + SHAP means every alert explains itself.
>
> Clone → `make demo` → dashboard opens at `http://localhost:5173` with a pre-recorded 5-scene attack PCAP playing.

---

## 🚀 Quick Start

### Interview mode — shows the full ML pipeline running live

```bash
# Prerequisites: Python 3.12, pip
make demo
# Opens http://localhost:5173
# Replays 5-scene attack PCAP: SQLi → port scan → DDoS → XSS
```

### Recruiter mode — zero setup, needs Docker

```bash
docker compose up
# Open http://localhost:5173
# Attacks replay on loop — dashboard shows live alerts
```

### CLI only — replay demo attacks

```bash
pip install -e .
python scripts/generate_demo_pcap.py --out data/demo.pcap
packetsentry replay data/demo.pcap --speed 0.0 --output json
# → 4 alerts: SQLi (CRITICAL), port scan, DDoS, XSS
```

### Live capture — your actual network traffic

```bash
packetsentry serve &           # start web backend
packetsentry live --no-tui     # capture your interface
# Open http://localhost:5173
```

Requirements: Npcap on Windows, root/CAP\_NET\_RAW on Linux.

---

### Live Capture with TUI Dashboard

```bash
# Windows (requires Npcap — https://npcap.com)
packetsentry live --interface "Wi-Fi"

# Linux (requires root or CAP_NET_RAW)
sudo packetsentry live --interface eth0
```

### Verify Installation

```bash
python -m pytest tests/ -q
# 297 passed ✅
```

---

## 🌍 Live Demo

| | URL |
|---|---|
| **Dashboard** | [https://packet-sentry.vercel.app](https://packet-sentry-git-main-shreyas-shringares-projects.vercel.app/) |
| **Backend API** | https://packetsentry-production.up.railway.app |
| **API Docs** | https://packetsentry-production.up.railway.app/docs |

> Click **TRY DEMO** on the dashboard — no login required. Pre-recorded attack alerts with full SHAP attribution.  
> Admin login available with credentials from the project owner.

> **⚠️ Cloud limitation:** Live packet capture requires raw socket access (`libpcap`/Npcap) which cloud containers block. The Vercel + Railway deployment showcases the UI and pre-recorded demo data. **For full live capture, run locally** — see [Quick Start](#-quick-start).

<p align="center">
  <img src="docs/screenshot_dashboard.png" alt="PacketSentry Web Dashboard" width="100%">
</p>

<p align="center">
  <em>Real-time dashboard — 7-model ensemble scores, alert feed, SHAP attribution</em>
</p>

<p align="center">
  <a href="#-architecture">Architecture</a> •
  <a href="#-7-model-ensemble">Ensemble</a> •
  <a href="#-key-features">Features</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-project-structure">Structure</a> •
  <a href="#-tech-stack">Tech Stack</a> •
  <a href="#-contributing">Contributing</a>
</p>

---

## 📋 Table of Contents

- [Quick Start](#-quick-start)
- [Live Demo](#-live-demo)
- [Why PacketSentry?](#-why-packetsentry)
- [Architecture](#-architecture)
- [7-Model Ensemble](#-7-model-ensemble)
- [Key Features](#-key-features)
- [Usage](#-usage)
- [Outputs & Results](#-outputs--results)
- [Project Structure](#-project-structure)
- [Tech Stack](#-tech-stack)
- [Test Suite](#-test-suite)
- [Research References](#-research-references)
- [Contributing](#-contributing)
- [License](#-license)
- [Architecture Deep-Dive](ARCHITECTURE.md)

---

## 💡 Why PacketSentry?

Commercial NIDS tools like Snort and Suricata are **black boxes** — they detect intrusions but never explain *why*. SOC analysts are left guessing.

PacketSentry takes a different approach:

- 🔍 **Every alert is explainable** — SHAP feature attribution on every detection
- 🧠 **7 complementary detectors** — signatures, supervised ML, unsupervised anomaly, temporal patterns, and graph topology analysis running simultaneously
- 🔧 **Core algorithms built from scratch** — Aho-Corasick trie and GraphSAGE GNN with zero black-box library dependencies
- 📊 **Self-calibrating** — adaptive ensemble weights: FP feedback depresses noisy detectors, TP recovery nudges them back (RECOVERY_RATE=0.05)
- 🧬 **Attack memory** — ChromaDB stores 64-dim fingerprints of every alert for similarity search
- 🖥 **Scriptable CLI** — `--output json` on all query commands, `--bpf` filter on replay, pipeable to `jq`/SIEM

> See [ARCHITECTURE.md](ARCHITECTURE.md) for gate1→gate2 design rationale and adaptive weight math.

> *"PacketSentry applies Zero Trust philosophy: every packet is treated as potentially malicious until it passes both signature verification AND anomaly scoring. The ensemble arbiter IS the verification layer."*

---

## 🏗 Architecture

```
                        ┌──────────────────────────────┐
                        │   Live Traffic / PCAP File   │
                        └──────────────┬───────────────┘
                                       ▼
                        ┌──────────────────────────────┐
                        │   Scapy Capture Layer        │
                        │   live.py  |  replay.py      │
                        └──────────────┬───────────────┘
                                       ▼
                        ┌──────────────────────────────┐
                        │   Detection Pipeline         │
                        │   capture/pipeline.py        │
                        └──────────────┬───────────────┘
                                       ▼
              ┌────────────────────────────────────────────────┐
              │              Flow Tracker                      │
              │   Bidirectional 5-tuple grouping, 60s window   │
              └────────────────────┬───────────────────────────┘
                                   ▼
              ┌────────────────────────────────────────────────┐
              │          Feature Extractor (23 dims)           │
              │   NSL-KDD aligned: duration, bytes, flags,    │
              │   connection behavior, service rates           │
              └────────────────────┬───────────────────────────┘
                                   ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │                   7-MODEL DETECTION ENSEMBLE                     │
   │                                                                  │
   │  ┌───────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────────┐  │
   │  │Aho-Corasick│ │ XGBoost  │ │ Random   │ │ Isolation Forest │  │
   │  │ (scratch) │ │ + SHAP   │ │ Forest   │ │ (self-trains)    │  │
   │  │ w=0.20    │ │ w=0.22   │ │ w=0.08   │ │ w=0.12           │  │
   │  └───────────┘ └──────────┘ └──────────┘ └──────────────────┘  │
   │  ┌───────────────────┐ ┌──────────────┐ ┌───────────────────┐  │
   │  │ Transformer AE    │ │ GNN          │ │ Z-Score           │  │
   │  │ (temporal)        │ │ (GraphSAGE,  │ │ (Welford online)  │  │
   │  │ w=0.15            │ │  scratch)    │ │ w=0.08            │  │
   │  │                   │ │ w=0.15       │ │                   │  │
   │  └───────────────────┘ └──────────────┘ └───────────────────┘  │
   └──────────────────────────┬───────────────────────────────────────┘
                              ▼
              ┌────────────────────────────────────────┐
              │       Ensemble Arbiter (0.35)          │
              │  Weighted confidence + FP feedback     │
              └────────────────┬───────────────────────┘
                               ▼
              ┌────────────────────────────────────────┐
              │          Alert Engine                   │
              │  Severity · Dedup · SHAP explanation    │
              └──────┬─────────────────┬───────────────┘
                     ▼                 ▼
           ┌──────────────┐  ┌──────────────────┐
           │   DuckDB     │  │    ChromaDB       │
           │ "What        │  │ "What does this   │
           │  happened?"  │  │  look like?"      │
           └──────────────┘  └──────────────────┘
                     └──────────┬──────────┘
                                ▼
              ┌────────────────────────────────────────┐
              │       Textual TUI Dashboard            │
              │  StatsBar · FlowLog · AlertPanel       │
              └────────────────────────────────────────┘
```

---

## 🎯 7-Model Ensemble

| # | Model | Weight | Type | What It Catches | From Scratch? |
|---|-------|--------|------|-----------------|:---:|
| 1 | **Aho-Corasick** | 0.20 | Signature | SQLi, XSS, path traversal, known CVE patterns | ✅ |
| 2 | **XGBoost + SHAP** | 0.22 | Supervised | Learned attack features (NSL-KDD, 97% precision) | — |
| 3 | **Random Forest** | 0.08 | Supervised | Baseline comparison model | — |
| 4 | **Isolation Forest** | 0.12 | Unsupervised | Statistical outliers from your network's baseline | — |
| 5 | **Transformer AE** | 0.15 | Temporal | Slow port scans, C2 beaconing, DDoS ramp-ups | — |
| 6 | **GNN (GraphSAGE)** | 0.15 | Topology | DDoS fan-out, port scan stars, C2 infrastructure | ✅ |
| 7 | **Z-Score** | 0.08 | Statistical | Per-feature Welford online anomaly detection | — |

> 💡 **Every alert includes SHAP feature attribution** — top-5 contributing features with scores (e.g., `dst_bytes ↑0.42, flag_syn ↑0.31`). No black-box decisions.

---

## ✨ Key Features

<details>
<summary><strong>🔬 From-Scratch Algorithms</strong></summary>

- **Aho-Corasick**: Trie data structure + BFS failure function — O(n) multi-pattern matching regardless of pattern count. 1 or 10,000 signatures, same speed.
- **GraphSAGE GNN**: Complete graph neural network via raw matrix operations — no PyTorch Geometric. Models live traffic as a dynamic graph (IPs as nodes, flows as edges). Catches **topology attacks** invisible to per-flow classifiers.

</details>

<details>
<summary><strong>🧠 Self-Training Detectors</strong></summary>

- **Isolation Forest** self-trains after 100 flows of network baseline
- **Transformer AE** self-trains after 2000 flows (20 epochs)
- **GNN** self-trains after 2000 flows on graph topology
- The ensemble's **FP feedback loop** automatically reduces weights for noisy detectors

</details>

<details>
<summary><strong>🔍 Explainable AI (GDPR Compliant)</strong></summary>

- **SHAP TreeExplainer** on every XGBoost alert
- Top-5 contributing features shown per alert
- Satisfies GDPR's "right to explanation" requirement
- Example: `"High dst_bytes (+0.42), SYN flood pattern (+0.31), unusual srv_count (+0.18)"`

<p align="center">
  <img src="docs/shap_waterfall_example.png" alt="SHAP Waterfall — per-alert feature attribution" width="80%">
</p>

</details>

<details>
<summary><strong>💾 Dual Storage Architecture</strong></summary>

Two complementary stores for different query patterns:

| Store | Technology | Query Type |
|-------|-----------|-----------|
| **DuckDB** | Columnar SQL | `WHERE severity='HIGH' AND ts > now()-1h` |
| **ChromaDB** | Vector (cosine) | `find_similar(embedding, n=5)` |

DuckDB answers **"what happened"**. ChromaDB answers **"what does this look like"**.

</details>

<details>
<summary><strong>📊 Real-Time TUI Dashboard</strong></summary>

- Live packets-per-second, flow count, and alert count
- Scrolling flow log table
- Severity-coded alert panel (🔴 CRITICAL → 🟠 HIGH → 🟡 MED → ⚪ LOW)
- Keyboard shortcuts: `q` quit, `p` pause/resume

</details>

---

## 📖 Usage

### View Alert History

```bash
packetsentry alerts --last 50
```

### Red-Team Posture Validation (Simulator)

Verify the end-to-end security pipeline (Gate 1 Rules & Gate 2 ML Ensemble) by running the local attack traffic simulator directly against your interface:

```bash
# Execute red-team simulator (triggers SQLi, path traversals, SYN Floods, & volume spikes)
./scripts/generate_attacks.sh
```

## Web Dashboard (Phase 2)

A rugged, high-contrast **Stark Industries Cyber-Industrial Neo-Brutalist Dashboard** (built with React 19 + Vite + Tailwind CSS + FastAPI) featuring live WebSocket streaming, instant rule enforcement, and visual ensemble explanation.

### 🎨 Design Aesthetic & Styling
* **Militaristic Utilitarianism:** Uses stark `#C0C0C0` (retro industrial brushed steel) backgrounds, sharp solid black borders (`border-2 border-black`), and flat offset neo-brutalist shadows (`shadow-[4px_4px_0px_0px_rgba(0,0,0,1)]`).
* **Phosphor CRT Stream:** Custom scanline filter overlay (`crt-scanlines`) mimicking physical hardware terminal feeds with phosphor-green highlights (`#00FF41`).
* **No Smooth Delays:** Snappy, immediate feedback transitions with strict monospace typography (`font-mono`) for all packet logs and network dimensions.

### ⚡ Hybrid Dual-Gate Architecture
* **Gate 1: Deterministic Filter (`signatures/rules.yaml`):** An high-speed Multi-Pattern Aho-Corasick engine checks payloads instantly. Matches bypass the costly ML prediction models with 100% mathematical certainty, saving server cycles.
* **Gate 2: Probabilistic Ensemble:** Unmatched packets are forwarded to the 7-model ML pipeline (XGBoost, GNN, Transformer AE, etc.).
* **Split-Enforcement Stats:** The dashboard explicitly separates **Gate 1 Rules Blocks** from **Gate 2 Probabilistic Anomalies** in real-time.

### Quick Start

**With Docker:**
```bash
cd packetsentry-web
docker-compose up
```
Dashboard: http://localhost:5173 | API: http://localhost:8000/docs

**Without Docker:**
```bash
# Terminal 1 — backend
cd packetsentry-web/backend
pip install -r requirements.txt
uvicorn main:app --reload

# Terminal 2 — frontend
cd packetsentry-web/frontend
npm install && npm run dev
```

### Screens
- **Overview** — 4 co-branded stat cards (Gate 1 Rules vs Gate 2 ML counts), active flow grids, 7-model weighted ensemble panel, alert feed.
- **Live Capture** — terminal control bar (`root@packetsentry:~$`), custom console dropdown, phosphor virtual scroll packet stream, polar threat radar, throughput chart.
- **Alert Detail** — SHAP explanation waterfall (satisfying GDPR "right to explanation"), ChromaDB vector similarity search.
- **Settings** — control panel sliders, alert thresholds, YAML signature files.

### Replay with BPF Filter

```bash
packetsentry replay capture.pcap --bpf "tcp port 80"          # HTTP only
packetsentry replay capture.pcap --bpf "src host 192.168.1.1"  # single host
```

### Headless / Scriptable Output

```bash
# Stream alerts as NDJSON — pipe to jq, grep, or SIEM
packetsentry replay attack.pcap --output json | jq '.alerts[] | select(.severity=="CRITICAL")'

# Live headless (no TUI)
packetsentry live --interface eth0 --no-tui | tee alerts.jsonl
```

### Benchmark Aho-Corasick vs Regex

```bash
packetsentry bench --patterns 1000 --text-size 10MB
```

<details>
<summary><strong>🏋️ Training XGBoost on NSL-KDD</strong></summary>

```bash
# 1. Download NSL-KDD dataset
mkdir -p data/nslkdd
# Place KDDTrain+.txt and KDDTest+.txt in data/nslkdd/

# 2. Train with Optuna HPO + SMOTE
python scripts/train_xgboost.py --dataset data/nslkdd/ --output models/

# Output:
# Best trial: ROC-AUC 0.9735
# Exported: models/xgb_nslkdd.json + models/xgb_metadata.json
```

</details>

---

## 📊 Outputs & Results

Full CLI outputs, web dashboard screenshots, and ML benchmark results:

**[→ docs/OUTPUTS.md](docs/OUTPUTS.md)**

Includes:
- CLI command outputs (`replay`, `alerts`, `explain`, `status`, `bench`)
- TUI dashboard and web dashboard screenshots
- NSL-KDD benchmark table (F1 / Precision / Recall / ROC-AUC per model)
- SHAP beeswarm + waterfall plots, ROC curves, confusion matrix, UMAP projection

---

## 📁 Project Structure

```
packetsentry/
├── 📦 capture/
│   ├── pipeline.py          # End-to-end orchestrator (the "main" brain)
│   ├── live.py              # Scapy sniff loop → ParsedPacket
│   └── replay.py            # PCAP playback with speed control
│
├── 🔍 detection/
│   ├── aho_corasick.py      # FROM SCRATCH — Trie + BFS failure links
│   ├── gnn_detector.py      # FROM SCRATCH — GraphSAGE message passing
│   ├── xgboost_detector.py  # Primary classifier + SHAP explainability
│   ├── transformer_ae.py    # Temporal anomaly (self-attention encoder)
│   ├── random_forest.py     # Baseline comparison
│   ├── isolation_forest.py  # Unsupervised, self-trains on 100 flows
│   ├── zscore.py            # Welford online z-score
│   ├── ensemble.py          # 7-model weighted arbiter + FP feedback
│   └── explainer.py         # SHAP TreeExplainer wrapper
│
├── 🧬 features/
│   ├── flow_tracker.py      # Bidirectional flow grouping (60s window)
│   ├── extractor.py         # 23 NSL-KDD aligned feature computation
│   └── preprocessor.py      # StandardScaler + NaN handling + persistence
│
├── 💾 storage/
│   ├── embedding.py         # 64-dim L2-normalized Transformer hidden state
│   └── vector_store.py      # ChromaDB cosine similarity wrapper
│
├── 🚨 alerts/
│   ├── engine.py            # Severity classification + dedup + routing
│   └── store.py             # DuckDB persistence layer
│
├── 📊 tui/
│   └── dashboard.py         # Textual TUI (StatsBar, FlowLog, AlertPanel)
│
├── 🧪 dissector/            # Protocol parsers (Ethernet/IP/TCP/UDP/DNS)
│
└── cli.py                   # Typer CLI entrypoint
```

---

## 📊 Benchmark Results — NSL-KDD (22,544 test samples)

| Model | F1 | Precision | Recall | ROC-AUC |
|---|---|---|---|---|
| XGBoost + SHAP | 0.7835 | 0.9662 | 0.6589 | 0.9498 |
| Random Forest | 0.7443 | 0.9664 | 0.6052 | 0.9654 |
| Isolation Forest *(unsupervised)* | 0.7945 | 0.9650 | 0.6752 | 0.9250 |
| Z-Score *(statistical)* | 0.3637 | 0.8697 | 0.2300 | 0.8469 |
| Transformer AE *(temporal)* | — | — | — | — |
| GNN / GraphSAGE | topology-only* | — | — | — |
| Aho-Corasick | signature-only* | — | — | — |

> *GNN requires a live network graph; Aho-Corasick requires raw packet payloads. Both contribute to the live ensemble but are not scored against per-flow datasets.*
>
> XGBoost 5-fold CV F1 = 0.999 on KDDTrain+; test F1 = 0.784 on KDDTest+. Gap reflects the known NSL-KDD train→test distribution shift — KDDTest+ contains novel attack subtypes absent from the training set, a documented property of the dataset.
>
> Reproduce: `python scripts/evaluate_all.py --dataset data/nslkdd/ --output results/`

> **Note:** TransformerAE and GNN benchmarks require running `python scripts/evaluate_all.py run --dataset data/nslkdd/` locally (5–10 min). Output saved to `results/metrics_summary.json`.

### SHAP Feature Attribution

Every alert ships with a SHAP explanation. Top features driving attack classification:

![SHAP Beeswarm](docs/shap_beeswarm.png)

### ROC Curves

![ROC Curves](docs/roc_curves.png)

### Confusion Matrix (XGBoost)

![Confusion Matrix](docs/confusion_matrix_xgboost.png)

### Attack Class Separation (UMAP)

64-dim flow embeddings projected to 2D — distinct clusters for DoS, Probe, R2L, U2R:

![UMAP Projection](docs/embeddings_umap.png)

### Model Comparison

![Model Comparison](docs/model_comparison.png)

---

## ⚙️ Tech Stack


| Layer | Technology | Why This Choice |
|-------|-----------|----------------|
| **Capture** | Scapy 2.5 | Python-native pcap, cross-platform |
| **Signatures** | Aho-Corasick *(scratch)* | O(n) multi-pattern — same speed for 1 or 10,000 patterns |
| **ML Primary** | XGBoost 2.0 + SHAP | Industry standard for tabular + native explainability |
| **Temporal** | Transformer AE *(PyTorch)* | Self-attention captures long-range dependencies |
| **Topology** | GraphSAGE GNN *(scratch)* | E-GraphSAGE-inspired, catches DDoS/scan topology patterns |
| **Unsupervised** | Isolation Forest | Self-trains on your network's unique baseline |
| **Statistical** | Z-Score *(Welford)* | Online mean/variance — zero memory overhead |
| **Vector Memory** | ChromaDB 0.4 | Cosine similarity over 64-dim attack fingerprints |
| **Alert Store** | DuckDB 0.10 | In-process OLAP — 10× faster than SQLite for analytics |
| **Dashboard** | Textual 0.52 | Rich terminal UI with reactive updates |
| **CLI** | Typer 0.12 | Type-hint driven, auto-generated `--help` |
| **Training** | Optuna + SMOTE | Bayesian HPO + class imbalance handling |
| **Testing** | pytest | 294 tests, 72% coverage |
| **Linting** | Ruff | Replaces flake8 + black + isort |

---

## 🧪 Test Suite

```
Phase 1 — Scaffold + Aho-Corasick .............. 73 tests  ✅
Phase 2 — Dissectors + Flow + Features ......... 64 tests  ✅
Phase 3 — XGB + RF + IF + ZS + Ensemble ........ 55 tests  ✅
Phase 4 — Transformer AE + GNN + Storage ....... 42 tests  ✅
Phase 5 — Pipeline + Capture + Alerts ........... 7 tests  ✅
Phase 6 — Severity + TUI + Integration ......... 56 tests  ✅
──────────────────────────────────────────────────────────────
TOTAL                                           297 tests  ✅
Coverage                                            72%
```

### 📊 Code Coverage

| Module | Coverage |
|--------|:--------:|
| `detection/aho_corasick.py` | 99% |
| `detection/ensemble.py` | 100% |
| `detection/gnn_detector.py` | 94% |
| `detection/transformer_ae.py` | 96% |
| `features/flow_tracker.py` | 99% |
| `features/extractor.py` | 99% |
| `capture/pipeline.py` | 92% |
| `alerts/engine.py` | 98% |

---

## 📚 Research References

This project draws inspiration from recent NIDS research:

| Paper | Year | Key Contribution | Influence on PacketSentry |
|-------|:----:|-----------------|--------------------------|
| **E-GraphSAGE** *(Lo et al.)* | 2022 | Edge-centric GNN for flow-based NIDS | Inspired our from-scratch GNN architecture |
| **DIGNN-A** *(Liu & Guo)* | 2025 | Dynamic graph + multi-head attention, 99.96% on UNSW-NB15 | Validated dynamic graph approach |
| **E-GraphSAGE++** | 2024 | Improved edge features + scalability | Informed edge feature engineering |
| **GConvTrans** | 2024 | Hybrid GNN + Transformer | Confirmed dual temporal+topology approach |
| **CiENA GNN** *(Ciena Research)* | 2024 | In-time graphical neural network detection | Informed real-time graph construction |

---

## 🤝 Contributing

Contributions are welcome! Here's how:

1. **Fork** the repository
2. **Create** your feature branch (`git checkout -b feat/amazing-feature`)
3. **Commit** your changes (`git commit -m 'feat(module): add amazing feature'`)
4. **Push** to the branch (`git push origin feat/amazing-feature`)
5. **Open** a Pull Request

### Commit Convention

```
feat(module): description     # New feature
fix(module): description      # Bug fix
test(module): description     # Adding tests
docs: description             # Documentation
```

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

## 👤 Author

**Shreyas Shringare**

- GitHub: [@shreyshringare](https://github.com/shreyshringare)

---

<p align="center">
  <sub>Built with ❤️ and a deep suspicion of every packet on the wire.</sub>
</p>
