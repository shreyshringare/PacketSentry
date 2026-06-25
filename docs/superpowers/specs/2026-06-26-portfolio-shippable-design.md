# PacketSentry: Portfolio-Shippable Design

**Date:** 2026-06-26  
**Goal:** Full end-to-end working system + one-command demo + live WebSocket dashboard  
**Audience:** Works locally for an interviewer AND works on a fresh clone by a recruiter

---

## Overview

Four work streams executed in dependency order:

1. **Foundation fixes** — make the existing code actually correct
2. **Demo PCAP** — curated attack traffic anyone can replay
3. **One-command setup** — `make demo` (interview) + `docker compose up` (recruiter)
4. **Live WebSocket feed** — real-time alerts and stats in the dashboard

Streams 2–4 depend on Stream 1. Streams 2, 3, 4 are otherwise independent and can be executed in parallel.

---

## Stream 1: Foundation Fixes

Six targeted fixes. Each has a test. None change public interfaces.

### Fix 1.1: Gate 1 null features crash
**File:** `packetsentry-web/backend/routers/capture.py`  
**Problem:** When Aho-Corasick fires (Gate 1 hit), `alert_callback(result, None, src_ip, dst_ip, dst_port)` is called with `features=None`. If the web backend callback accesses `features.anything`, it raises `AttributeError`.  
**Fix:** Guard every `features` access in the callback with `if features is not None`.  
**Test:** Add test that triggers Gate 1 hit and verifies callback doesn't crash with `features=None`.

### Fix 1.2: RandomForest model artifact
**File:** `scripts/train_rf.py` → `models/rf_nslkdd.pkl`  
**Problem:** `rf_nslkdd.pkl` is missing. `RandomForestDetector` returns 0.0 silently.  
**Fix:** Run `scripts/train_rf.py` against NSL-KDD dataset, commit output to `models/rf_nslkdd.pkl`.  
**Test:** Existing `test_xgboost_detector.py` pattern — verify RF scores non-zero on a known attack vector.

### Fix 1.3: Train/serve feature alignment
**Files:** `scripts/train_xgboost.py`, `packetsentry/features/extractor.py`, `packetsentry/detection/xgboost_detector.py`  
**Problem:** XGBoost trained on 23 columns from NSL-KDD via `_FEATURE_MAP`. Runtime produces 23 features via `FlowFeatures.to_vector()`. The mapping must be identical in name, order, and encoding — unverified.  
**Fix:**
- Read full `_FEATURE_MAP` and verify every key matches a `FEATURE_NAMES` entry from `explainer.py` in the same position.
- Verify `protocol_type` encoding: training must encode `{tcp→0, udp→1, icmp→2, other→3}` to match `_protocol_type()` in `extractor.py`.
- Add startup assertion in `XGBoostDetector.__init__`: load `xgb_metadata.json`, compare `feature_names` list against `FEATURE_NAMES` — raise `RuntimeError` if mismatch.  
**Test:** Unit test that instantiates `XGBoostDetector` and confirms no assertion error (feature names match).

### Fix 1.4: Settings.tsx hardcoded URL
**File:** `packetsentry-web/frontend/src/screens/Settings.tsx:45`  
**Problem:** `fetch("http://localhost:8000/api/settings", ...)` hardcoded — broken in any deployed environment.  
**Fix:** Replace with the `VITE_API_URL` env var pattern from `client.ts`:
```typescript
import { apiFetch } from "../api/client";
// replace direct fetch with apiFetch("/api/settings", ...)
```
**Test:** Manual — confirm Settings page loads in production Vercel deployment.

### Fix 1.5: CORS production logging
**File:** `packetsentry-web/backend/main.py`  
**Problem:** `CORS_ORIGINS` defaults to `localhost` only. Misconfiguration causes silent frontend failure in production.  
**Fix:** No code change to CORS logic. Add startup log:
```python
logger.info("CORS origins: %s", _ALLOWED_ORIGINS)
```
Document in README: set `CORS_ORIGINS=https://<your-vercel-url>` in Railway environment variables.

### Fix 1.6: AhoCorasick type contract
**File:** `packetsentry/detection/aho_corasick.py`  
**Problem:** Patterns added as `str` (decoded from bytes), `search()` called with `bytes`. Type contract unverified.  
**Fix:** Read `search()` implementation. If it expects `str`, decode payload before calling: `self._aho.search(payload.decode("utf-8", errors="replace"))`. If it expects `bytes`, store patterns as `bytes`. One-line fix either way.  
**Test:** Existing `test_aho_corasick.py` covers this if tests pass — confirm binary payload test still passes.

---

## Stream 2: Demo PCAP

**Output file:** `data/demo.pcap` (committed, ~500KB)  
**Generator:** `scripts/generate_demo_pcap.py` (enhance existing file)

### Attack Scenarios (5 scenes, sequential)

| Scene | Type | Packets | Detection path |
|---|---|---|---|
| 1 | Normal baseline | 200 | Nothing — seeds IF/ZScore baseline |
| 2 | SQL injection | 15 | Gate 1 — `UNION SELECT`, `' OR 1=1--` in TCP payload |
| 3 | Port scan | 100 | Gate 2 — high `diff_srv_rate`, low `dst_bytes`, GNN high-degree |
| 4 | DDoS fan-in | 80 | Gate 2 — many srcs → 1 dst, IF anomaly, GNN star pattern |
| 5 | XSS payload | 10 | Gate 1 — `<script>`, `onerror=` in HTTP payload |

### Constraints
- All IPs from RFC 5737 documentation ranges (`192.0.2.x`, `198.51.100.x`) — no real hosts
- Flow timeout set to `5.0s` for demo replay (overridden via `DetectionPipeline(flow_timeout=5.0)`)
- Realistic Ethernet/IP/TCP framing — `PcapReader` reads natively, no special handling
- Normal baseline (Scene 1) runs first so IF and ZScore are non-silent before attacks arrive
- Replay at `speed=0.0`: ~3 seconds total. At `speed=1.0`: ~45 seconds

### CLI usage
```bash
packetsentry replay data/demo.pcap --output json --speed 0
# → 4 alerts: scenes 2, 3, 4, 5 with SHAP attributions
```

---

## Stream 3: One-Command Setup

### Interview mode: `make demo`

**`Makefile` at repo root:**

```makefile
.PHONY: install download-data train demo-pcap serve demo clean

install:
	pip install -e ".[dev]"

download-data:
	@echo "[1/2] Downloading NSL-KDD dataset (~5MB)..."
	python scripts/download_nslkdd.py --output data/nslkdd/

train: download-data
	@echo "[2/2] Training XGBoost + Random Forest..."
	python scripts/train_xgboost.py --dataset data/nslkdd/ --output models/
	python scripts/train_rf.py --dataset data/nslkdd/ --output models/

demo-pcap:
	python scripts/generate_demo_pcap.py --output data/demo.pcap

serve:
	cd packetsentry-web/backend && uvicorn main:app --host 0.0.0.0 --port 8000 &
	cd packetsentry-web/frontend && npm run dev &

demo: install demo-pcap serve
	@echo "Dashboard: http://localhost:5173"
	@sleep 3
	packetsentry replay data/demo.pcap --speed 1.0

clean:
	rm -rf data/nslkdd/ models/*.pkl data/demo.pcap
```

**Pre-trained models committed:** `models/xgb_nslkdd.json` and `models/rf_nslkdd.pkl` (after Fix 1.2) are committed to the repo. `make train` is skippable — `make demo` uses committed models by default.

**`scripts/download_nslkdd.py`:** New script. Downloads from public NSL-KDD mirror, validates checksums, extracts to `data/nslkdd/`.

### Recruiter mode: `docker compose up`

**`docker-compose.yml` at repo root** (separate from `packetsentry-web/docker-compose.yml`):

```yaml
version: "3.9"
services:
  backend:
    build:
      context: packetsentry-web/backend
    ports:
      - "8000:8000"
    environment:
      CORS_ORIGINS: "http://localhost:5173"
    volumes:
      - ./models:/app/models:ro
      - ./data:/app/data:ro

  frontend:
    build:
      context: packetsentry-web/frontend
    ports:
      - "5173:80"
    environment:
      VITE_API_URL: "http://localhost:8000"
      VITE_WS_URL: "ws://localhost:8000/ws"
    depends_on:
      - backend

  demo-runner:
    build:
      context: .
      dockerfile: Dockerfile.cli
    command: packetsentry replay data/demo.pcap --speed 1.0 --output json
    depends_on:
      - backend
    restart: unless-stopped
    volumes:
      - ./data:/app/data:ro
```

**`Dockerfile.cli`:** New file at repo root. Installs `packetsentry` package only (no Scapy live capture — replay only in Docker).

**Live capture in Docker:** Disabled. `POST /api/capture/start` returns 503 with message `"Live capture unavailable in container mode"` when `DOCKER_MODE=true` env var is set.

### README quick start section

```markdown
## Quick Start

### Interview mode (shows full ML pipeline)
\`\`\`bash
make demo
# Opens http://localhost:5173 — attacks appear as alerts in real time
\`\`\`

### Recruiter mode (zero setup, needs Docker)
\`\`\`bash
docker compose up
# Open http://localhost:5173
\`\`\`

### Live capture (your actual network traffic)
\`\`\`bash
packetsentry serve &          # start web backend
packetsentry live --no-tui    # capture → dashboard
\`\`\`
Requires Npcap on Windows, root/CAP_NET_RAW on Linux.
```

---

## Stream 4: Live WebSocket Feed

### Architecture

Every alert emitted by `AlertEngine.process()` is broadcast via `WebSocketManager` to all connected dashboard clients. Stats (packet rate, flow count) broadcast every 2 seconds.

### Backend changes

**`packetsentry-web/backend/alerts/engine.py`** (or equivalent path):
```python
class AlertEngine:
    def __init__(self, ..., ws_manager=None):
        self._ws_manager = ws_manager

    def process(self, result, features, src_ip, dst_ip, dst_port):
        # existing DuckDB + ChromaDB write (unchanged)
        ...
        if self._ws_manager and result.is_alert:
            asyncio.create_task(self._ws_manager.broadcast({
                "type": "alert",
                "severity": confidence_to_severity(result.confidence),
                "confidence": round(result.confidence, 4),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "scores": {k: round(v, 4) for k, v in result.scores.items()},
                "ts": datetime.utcnow().isoformat() + "Z",
            }))
```

**`packetsentry-web/backend/main.py`** — inject `ws_manager` into `AlertEngine` at startup:
```python
_alert_engine = AlertEngine(..., ws_manager=_ws_manager)
```

Add background stats broadcaster task:
```python
@app.on_event("startup")
async def _start_stats_broadcaster():
    async def _broadcast_stats():
        while True:
            await asyncio.sleep(2)
            if _pipeline:
                await _ws_manager.broadcast({"type": "stats", **_pipeline.stats()})
    asyncio.create_task(_broadcast_stats())
```

### Frontend changes

**`packetsentry-web/frontend/src/hooks/useWebSocket.ts`** — add message routing:
```typescript
ws.onmessage = (e) => {
  const msg = JSON.parse(e.data);
  if (msg.type === "alert") onAlert?.(msg);
  if (msg.type === "stats") onStats?.(msg);
};
```

**Dashboard (`App.tsx` or main screen):**
- Alert feed: subscribe to `onAlert` → append row to alert list (no polling)
- Stat cards: subscribe to `onStats` → update packet/flow/alert counters live
- `ThroughputChart`: wire to `stats.bytes` from WebSocket stream (already exists)
- Remove `refetchOnWindowFocus` and any `refetchInterval` polling on the alert list

### What "live traffic" means per mode

| Mode | Traffic source | WebSocket shows |
|---|---|---|
| `make demo` | PCAP replay (`data/demo.pcap`) | Demo attacks appear as alerts in real time |
| `docker compose up` | `demo-runner` container replaying PCAP on loop | Same |
| `packetsentry live` (CLI + web) | Actual network interface (WiFi/Ethernet) | Real packets from your network, attacks trigger live alerts |

Live capture disabled in Docker (`DOCKER_MODE=true` → `POST /api/capture/start` returns 503).

---

## Execution Order

```
Stream 1 (fixes) → all other streams unblock
Stream 2 (demo PCAP) → Stream 3 (Makefile needs demo.pcap)
Stream 3 (setup)  → independent after Stream 1
Stream 4 (WebSocket) → independent after Stream 1
```

Recommended execution sequence:
1. Fix 1.6 (AhoCorasick — 1 line, unblocks correctness)
2. Fix 1.1 (Gate 1 null — 1 guard, prevents crash)
3. Fix 1.3 (train/serve alignment — highest risk if wrong)
4. Fix 1.2 (train RF artifact)
5. Fix 1.4 + 1.5 (frontend + CORS logging)
6. Stream 2 (demo PCAP)
7. Stream 4 (WebSocket)
8. Stream 3 (Makefile + Docker)

---

## Files Created / Modified

### New files
- `Makefile`
- `Dockerfile.cli`
- `docker-compose.yml` (root — separate from `packetsentry-web/docker-compose.yml`)
- `scripts/download_nslkdd.py`
- `data/demo.pcap`

### Modified files
- `packetsentry/detection/aho_corasick.py` — type contract fix
- `packetsentry/detection/xgboost_detector.py` — startup feature name assertion
- `packetsentry-web/backend/routers/capture.py` — null features guard
- `packetsentry-web/backend/main.py` — ws_manager injection, stats broadcaster, CORS log
- `packetsentry-web/backend/alerts/engine.py` — ws_manager param, broadcast call
- `packetsentry-web/frontend/src/hooks/useWebSocket.ts` — message type routing
- `packetsentry-web/frontend/src/screens/Settings.tsx` — remove hardcoded URL
- `packetsentry-web/frontend/src/App.tsx` (or dashboard screen) — wire WebSocket to UI
- `scripts/generate_demo_pcap.py` — full implementation of 5-scene PCAP
- `scripts/train_rf.py` — verify accepts `--dataset` and `--output` flags (match XGBoost script)
- `README.md` — quick start section

### Unchanged
- `packetsentry/capture/pipeline.py` — Gate 1/2 logic untouched
- `packetsentry/detection/ensemble.py` — weights untouched
- All 294 existing tests — must stay green
