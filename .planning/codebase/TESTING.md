# Testing Patterns

**Analysis Date:** 2026-06-25

## Test Framework

**Runner:**
- pytest — config in `pyproject.toml` (`[tool.pytest.ini_options]`)

**Assertion Library:**
- pytest built-in assertions + `pytest.approx` for all float comparisons

**Coverage:**
- pytest-cov — auto-attached via `addopts`

```toml
# pyproject.toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "--cov=packetsentry --cov-report=term-missing"
```

**Run Commands:**
```bash
pytest                                              # Run all 294 tests with coverage
pytest --no-cov                                     # Skip coverage for speed
pytest tests/test_ensemble.py -v                   # Single file, verbose
pytest tests/test_ensemble.py::TestDecide::test_threshold_boundary_above -v  # Single test
pytest -k "Warmup"                                  # Filter by name pattern
```

## Test File Organization

**Location:**
- Core engine tests: `tests/` (project root) — 19 files, 294 tests total
- Web backend tests: `packetsentry-web/backend/tests/` — 3 files (NOT included in default `testpaths`)

**Naming:**
- `test_<module_name>.py` — maps 1:1 to the `packetsentry` module being tested

**Structure:**
```
tests/
├── __init__.py                    # Empty — no shared fixtures via conftest
├── test_aho_corasick.py           # detection/aho_corasick.py — 33 tests
├── test_alert_engine.py           # alerts/engine.py — 7 tests
├── test_alert_store.py            # alerts/store.py — 3 tests
├── test_api_routers.py            # API routers — 14 tests
├── test_dissector.py              # capture/dissectors.py — 40 tests
├── test_ensemble.py               # detection/ensemble.py — 19 tests
├── test_evaluate_all.py           # evaluation harness — 6 tests
├── test_extractor.py              # features/extractor.py — 25 tests
├── test_flow_tracker.py           # features/flow_tracker.py — 28 tests
├── test_gnn_detector.py           # detection/gnn_detector.py — 18 tests
├── test_integration.py            # E2E: ParsedPacket → DecisionResult — 10 tests
├── test_isolation_zscore.py       # detection/isolation_forest.py + zscore — 15 tests
├── test_pipeline.py               # capture/pipeline.py — 7 tests
├── test_preprocessor.py           # features/preprocessor.py — 11 tests
├── test_severity.py               # alerts/severity.py — 5 tests
├── test_storage.py                # storage (DuckDB + ChromaDB) — 4 tests
├── test_transformer_ae.py         # detection/transformer_ae.py — 13 tests
├── test_tui.py                    # TUI widgets — 14 tests
└── test_xgboost_detector.py       # detection/xgboost_detector.py + explainer — 22 tests

packetsentry-web/backend/tests/
├── test_alerts_router.py          # Web API alerts router
├── test_auth.py                   # Web API auth
└── test_ws_manager.py             # WebSocket manager
```

## Test Structure

**Suite Organization — classes group tests by behavioral contract:**
```python
class TestDecisionResultDataclass:
    def test_fields_exist(self) -> None:
        dr = DecisionResult(is_alert=True, confidence=0.7, scores=_scores(), explanation=None)
        assert dr.is_alert is True
        assert dr.confidence == pytest.approx(0.7)

class TestDecide:
    def test_all_zeros_no_alert(self) -> None:
        arb = EnsembleArbiter()
        result = arb.decide(_scores())
        assert result.is_alert is False

    def test_threshold_boundary_above(self) -> None:
        arb = EnsembleArbiter()
        result = arb.decide(_scores(aho=1.0, xgb=1.0, iso=1.0))  # 0.54 > 0.50
        assert result.is_alert is True
```

**Patterns:**
- All test methods annotated `-> None`
- Deferred imports inside test methods for detector tests (`from packetsentry.X import Y`) — avoids import-time side effects, allows testing missing-model graceful fallback
- Module-level imports used only for data classes, pure types, and stdlib
- Class docstrings state the behavioral contract, not implementation

## Mocking

**Framework:** `unittest.mock.MagicMock`

**Storage injection pattern (AlertEngine):**
```python
@pytest.fixture
def engine():
    return AlertEngine(
        db_store=MagicMock(),
        chroma_store=MagicMock(),
        embedding_extractor=MagicMock(),
        dedup_seconds=1.0
    )

def test_process_ignores_non_alerts(self, engine) -> None:
    result = DecisionResult(is_alert=False, confidence=0.2, scores={}, explanation=None)
    engine.process(result, _feat(), "1.1.1.1", "2.2.2.2", 80)
    engine.db_store.insert_alert.assert_not_called()
    engine.chroma_store.store_alert.assert_not_called()
```

**Web API injection pattern (FastAPI routers):**
```python
def _make_app(mock_alerts):
    from routers.alerts import router, set_dependencies
    mock_store = MagicMock()
    mock_store.get_recent_alerts.return_value = mock_alerts
    mock_arbiter = MagicMock()
    set_dependencies(mock_store, mock_arbiter)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)
```

**What to Mock:**
- External storage — DuckDB, ChromaDB: inject `MagicMock()` via constructor
- FastAPI dependencies: inject via `set_dependencies()` before `TestClient` construction
- Network I/O and live packet capture (`scapy`) — always mocked or skipped

**What NOT to Mock:**
- Core detection algorithms: `AhoCorasick`, `IsolationForestDetector`, `ZScoreDetector`, `TransformerAEDetector`, `GNNDetector` — test with real implementations and synthetic data
- Feature pipeline: `FlowFeatures`, `FlowTracker`, `FeatureExtractor` — use real objects
- `EnsembleArbiter` — real weighted voting logic tested directly with `_scores()` helper

## Fixtures and Factories

**Module-level factory functions (preferred over pytest fixtures for stateless data):**

```python
# FlowFeatures factory — used in nearly all detection tests
def _feat(
    src_bytes: int = 500,
    dst_bytes: int = 300,
    packet_count: int = 5,
    duration: float = 2.0,
    dst_port: int = 80,
) -> FlowFeatures:
    return FlowFeatures(
        duration=duration, protocol_type=0,
        src_bytes=src_bytes, dst_bytes=dst_bytes,
        flag_syn=1, flag_ack=3, flag_fin=1, flag_rst=0, flag_psh=1,
        packet_count=packet_count,
        avg_packet_size=(src_bytes + dst_bytes) / max(packet_count, 1),
        bytes_per_second=(src_bytes + dst_bytes) / max(duration, 0.001),
        packets_per_second=packet_count / max(duration, 0.001),
        count=0, srv_count=0, dst_host_count=0, dst_host_srv_count=0,
        serror_rate=0.0, rerror_rate=0.0,
        same_srv_rate=1.0, diff_srv_rate=0.0,
        src_port=12345, dst_port=dst_port,
    )
```

```python
# ParsedPacket factory — used in pipeline and integration tests
def _pkt(
    src: str = "10.0.0.1", dst: str = "10.0.0.2",
    sport: int = 50000, dport: int = 80,
    proto: int = 6, length: int = 512,
    flags: int = 0x02, payload: bytes = b"",
    ts_offset: float = 0.0,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=time.time() + ts_offset,
        src_ip=src, dst_ip=dst,
        src_port=sport, dst_port=dport,
        protocol=proto, length=length,
        flags=flags, payload=payload,
    )
```

```python
# Ensemble score dict factory — tests/test_ensemble.py
def _scores(
    aho: float = 0.0, xgb: float = 0.0, rf: float = 0.0,
    iso: float = 0.0, tae: float = 0.0, gnn: float = 0.0, zsc: float = 0.0,
) -> dict[str, float]:
    return {
        "aho_corasick": aho, "xgboost": xgb, "random_forest": rf,
        "isolation_forest": iso, "transformer_ae": tae,
        "gnn_detector": gnn, "zscore": zsc,
    }
```

**pytest fixture pattern — for stateful objects constructed once per test:**
```python
@pytest.fixture()
def sqli_engine() -> AhoCorasick:
    """Aho-Corasick loaded with SQL injection signatures."""
    ac = AhoCorasick()
    ac.add_pattern("SELECT * FROM")
    ac.add_pattern("UNION SELECT")
    ac.add_pattern("OR 1=1")
    ac.build()
    return ac
```

**Synthetic model construction (when no trained weights on disk):**
```python
def _make_synthetic_xgb():
    """Train a tiny XGBoost model on random data for testing — no real dataset needed."""
    import xgboost as xgb
    rng = np.random.default_rng(42)
    X = rng.random((100, 23)).astype(np.float32)
    y = (rng.random(100) > 0.5).astype(np.float32)
    # ... DMatrix + train + return booster
```

**Location:** All factories/fixtures are file-local. No shared `conftest.py`. No fixtures directory.

## Coverage

**Configuration:**
```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "--cov=packetsentry --cov-report=term-missing"
```

**Current state:** 294/294 tests passing (per `CLAUDE.md`)

**No enforced percentage target** — coverage is informational via `--cov-report=term-missing`

**View Coverage:**
```bash
pytest                                              # Term coverage in output
pytest --cov=packetsentry --cov-report=html        # HTML report → htmlcov/
```

**Known gaps:**
- `capture/live.py` — `scapy_to_parsed()` with malformed/adversarial Scapy packets
- `capture/replay.py` — `replay_pcap()` tested indirectly only via `test_integration.py`
- `cli.py` — Typer CLI commands have no dedicated tests
- Web router error paths and CORS behaviour — only happy paths in `packetsentry-web/backend/tests/`
- Frontend (`packetsentry-web/`) — zero JS/TS tests (no Jest/Vitest/Playwright)
- `alerts/engine.py` Gate 1 branch — Aho-Corasick hit passes `features=None`; web backend path for this case untested

## Test Types

**Unit Tests (majority — ~270/294):**
- Scope: single class or function, real implementation, mocked I/O
- Location: `tests/test_<module>.py`
- Examples: `tests/test_ensemble.py`, `tests/test_aho_corasick.py`, `tests/test_isolation_zscore.py`

**Integration Tests:**
- Scope: full pipeline — `ParsedPacket → FlowTracker → FeatureExtractor → EnsembleArbiter → DecisionResult`
- Location: `tests/test_integration.py`, `tests/test_pipeline.py`
- No mocking of internal components — real detectors, real feature extraction
- Two critical paths: Gate 1 (Aho-Corasick signature → instant CRITICAL alert) and Gate 2 (ML ensemble on completed flow via `flush()`)

**Web API Tests:**
- Framework: FastAPI `TestClient` (synchronous)
- Location: `packetsentry-web/backend/tests/`
- Dependencies injected via `set_dependencies()` before each test app construction

**E2E / Live capture:**
- Not present — live `scapy` capture cannot run in CI
- Covered synthetically via `ParsedPacket` factories in integration tests

## Common Patterns

**Warmup / cold-start — all self-training detectors must be silent before training:**
```python
def test_score_returns_zero_before_warmup(self) -> None:
    from packetsentry.detection.transformer_ae import TransformerAEDetector
    det = TransformerAEDetector(warmup=2000)
    assert det.score(_feat()) == pytest.approx(0.0)
```

**Score range — all detectors implement `score() → float` in [0.0, 1.0]:**
```python
def test_score_in_range(self) -> None:
    # ... warm or train detector ...
    score = det.score(_feat())
    assert 0.0 <= score <= 1.0
```

**Graceful fallback — missing model file must return 0.0, not raise:**
```python
def test_score_returns_zero_when_no_model(self) -> None:
    from packetsentry.detection.xgboost_detector import XGBoostDetector
    det = XGBoostDetector(model_path="/nonexistent/model.json")
    assert det.score(_sample_features()) == pytest.approx(0.0)
```

**State guard errors — Aho-Corasick must enforce build/search ordering:**
```python
def test_error_on_search_before_build(self):
    ac = AhoCorasick()
    ac.add_pattern("test")
    with pytest.raises(RuntimeError):
        ac.search("test payload")

def test_error_on_add_after_build(self):
    ac = AhoCorasick()
    ac.build()
    with pytest.raises(RuntimeError):
        ac.add_pattern("late pattern")
```

**Boundary testing — ensemble threshold at exactly 0.50:**
```python
def test_threshold_boundary_below(self) -> None:
    """Weighted sum just below 0.50 → no alert."""
    arb = EnsembleArbiter()
    result = arb.decide(_scores(xgb=1.0))  # weight 0.22 < 0.50
    assert result.is_alert is False

def test_threshold_boundary_above(self) -> None:
    """Weighted sum above 0.50 → alert."""
    arb = EnsembleArbiter()
    result = arb.decide(_scores(aho=1.0, xgb=1.0, iso=1.0))  # 0.20+0.22+0.12=0.54
    assert result.is_alert is True
```

## TDD Mandate

Per `CLAUDE.md`: "Tests before implementation for all `detection/` and `features/` modules."

Evidence: test file docstrings always open by stating design constraints the tests enforce (e.g., "Aho-Corasick from scratch — no ahocorasick library", "GNN: no PyTorch Geometric"). Tests for warmup silence, graceful fallback, and state guards reflect design decisions made before implementation, not discoveries after.

---

*Testing analysis: 2026-06-25*
