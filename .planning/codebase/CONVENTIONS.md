# Coding Conventions

**Analysis Date:** 2026-06-25

## Naming Patterns

**Files:**
- Module files: `snake_case.py` (`flow_tracker.py`, `xgboost_detector.py`, `isolation_forest.py`)
- Test files: `test_<module_name>.py` (`test_flow_tracker.py`, `test_xgboost_detector.py`)
- Script files: `snake_case.py` in `scripts/` (`train_xgboost.py`)

**Classes:**
- PascalCase throughout: `EnsembleArbiter`, `XGBoostDetector`, `IsolationForestDetector`, `FlowTracker`, `AlertEngine`, `DuckDBAlertStore`
- Dataclass names are noun-based: `FlowFeatures`, `ParsedPacket`, `DecisionResult`, `EthernetFrame`, `ExplanationResult`

**Functions and methods:**
- `snake_case` for all functions and methods
- Private methods/attributes prefixed with `_`: `_normalize()`, `_loaded`, `_buffer`, `_fp_tracker`, `_dedup_seconds`
- Module-level constants: `SCREAMING_SNAKE_CASE` (`_MIN_WEIGHT`, `_THRESHOLD`, `_RECOVERY_RATE`) — private constants use leading underscore

**Variables:**
- `snake_case` throughout; short loop vars (`k`, `v`, `buf`) in confined scopes only

## Type Annotations

**Coverage:** 100% — every public class, method, and function carries full type hints. Private methods are also typed.

**Patterns used:**
```python
# Return type always explicit
def score(self, features: FlowFeatures) -> float: ...
def decide(self, scores: dict[str, float], explanation: "ExplanationResult | None" = None) -> DecisionResult: ...
def parse(packet) -> EthernetFrame | None: ...

# Generic containers — Python 3.12 style (no `from typing import`)
self._last_alert_time: dict[tuple[str, str, int], datetime] = {}
self._fp_tracker: dict[str, list[bool]] = {}
self._buffer: list[np.ndarray] = []

# TYPE_CHECKING guard for circular imports
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from packetsentry.detection.explainer import ExplanationResult

# Forward references via string literals in signatures
explanation: "ExplanationResult | None" = field(default=None)
```

**`from __future__ import annotations`** is used in nearly all source files, enabling deferred annotation evaluation (Python 3.10+ syntax in 3.12 runtime).

## Docstring Style

**Style:** Google-style docstrings with `Args:` and `Returns:` sections.

**Coverage:** All public classes and all public methods have docstrings. Private helper methods (`_normalize`, `_evict_stale`) may omit them for brevity.

**Module-level docstrings:** Every `.py` file has a module docstring describing purpose, key design decisions, and usage examples. Example pattern from `extractor.py`:

```python
"""Feature extractor: computes 23 NSL-KDD aligned features per flow.

...design rationale...

Usage::

    extractor = FeatureExtractor()
    for flow in completed_flows:
        features = extractor.extract(flow)
        vec = features.to_vector()  # shape (23,), dtype float32
"""
```

**Class docstrings:**
```python
class EnsembleArbiter:
    """7-model confidence-weighted voting with self-calibrating FP feedback.

    All detectors must implement ``score(features) -> float``.

    Args:
        threshold: Decision boundary. Flows above this are alerts.
    """
```

**Method docstrings:**
```python
def decide(self, scores: dict[str, float], explanation: ...) -> DecisionResult:
    """Compute weighted confidence and make alert decision.

    Args:
        scores: Per-detector scores in [0.0, 1.0]. Unknown detector
                keys are silently ignored.
        explanation: Optional SHAP explanation from XGBoost.

    Returns:
        :class:`DecisionResult` with decision, confidence, and explanation.
    """
```

**Dataclass attributes** are documented in the class docstring under an `Attributes:` block (see `FlowFeatures` in `packetsentry/features/extractor.py` with all 23 fields documented).

## Import Style

**Absolute imports only.** No relative imports (`from . import` or `from ..` patterns) are used anywhere in the core `packetsentry/` package.

**Import order** (consistent with Ruff's `I` ruleset):
1. `from __future__ import annotations` (always first when present)
2. Standard library (`logging`, `time`, `threading`, `dataclasses`, `pathlib`)
3. Third-party packages (`numpy`, `xgboost`, `sklearn`, `torch`)
4. Internal `packetsentry.*` imports

**Lazy imports** for heavy optional dependencies (avoids import-time failures):
```python
# In score() and __init__(), not at module top-level
import xgboost as xgb
```

**Backend routers** (`packetsentry-web/backend/`) use absolute imports with `sys.path` manipulation for cross-package test access.

## Error Handling Patterns

**Pattern: Graceful degradation over crash.** All detectors follow a "return 0.0 if model absent, never raise" contract.

```python
# Canonical pattern in every detector
if not self._loaded or self._model is None:
    return 0.0

try:
    # inference
    return float(np.clip(proba, 0.0, 1.0))
except Exception as exc:
    logger.error("XGBoostDetector.score() failed: %s", exc)
    return 0.0
```

**Protocol dissectors** catch errors silently and return `None`:
```python
try:
    layer = packet["Ether"]
except (KeyError, Exception):
    logger.warning("ethernet.parse: no Ethernet layer in packet")
    return None
```

**`RuntimeError`** is raised for violated API contracts (e.g., calling `search()` before `build()` on `AhoCorasick`, or `add_pattern()` after `build()`). This is the only intentional exception-raising in the codebase.

**Unknown inputs** (unknown protocols, missing detector keys in scores dict) are silently ignored/logged, never raised.

## Logging Patterns

**Logger acquisition:** Module-level `logger = logging.getLogger(__name__)` in every source file that logs. No global logger or custom logger class.

**Log levels used:**
- `logger.debug(...)` — verbose operational events (ensemble decisions with scores dict)
- `logger.info(...)` — state transitions (model loaded, detector weight change)
- `logger.warning(...)` — degraded operation (model file missing, unknown packet layer)
- `logger.error(...)` — recoverable failures (inference exception caught, model load failed)

**Structured log message format** (percent-style, not f-strings, per logging best practice):
```python
logger.debug(
    "Ensemble decision: alert=%s confidence=%.3f scores=%s",
    result.is_alert, result.confidence,
    {k: f"{v:.2f}" for k, v in scores.items()},
)
logger.info("XGBoostDetector loaded from '%s'", model_path)
logger.warning(
    "XGBoost model not found at '%s' — scoring disabled. "
    "Run scripts/train_xgboost.py to create the model.",
    model_path,
)
```

**Rich console** (`from rich.console import Console`) is used only in `packetsentry/cli.py` for user-facing output; never in library code.

## Dataclass Usage Patterns

**`@dataclass`** is the standard data container. Used for:
- Protocol-layer results: `EthernetFrame`, `ParsedPacket`, `Flow`
- Feature vectors: `FlowFeatures` (23 fields, all typed)
- ML outputs: `DecisionResult`, `ExplanationResult`

**Mutable defaults** use `field(default=None)` or `field(default_factory=list)`:
```python
@dataclass
class DecisionResult:
    is_alert: bool
    confidence: float
    scores: dict[str, float]
    explanation: "ExplanationResult | None" = field(default=None)
```

**Plain `@dataclass`** (no `frozen=True`, no `slots=True`) — mutability is intentional for `Flow` which accumulates packets. Immutability is not enforced at the type level.

**`to_vector()` method pattern** on `FlowFeatures` — dataclass carries a method to convert to a numpy array for ML inference:
```python
def to_vector(self) -> np.ndarray:
    """Return the 23 features as a float32 numpy array."""
    ...
```

## Interface Contracts

**All detectors must implement:**
```python
def score(self, features: FlowFeatures) -> float:
    """Return anomaly/attack probability in [0.0, 1.0]."""
```

This is an informal (duck-typed) contract — there is no `ABC` base class enforcing it. The `EnsembleArbiter` operates on a `dict[str, float]` of pre-computed scores and never calls `score()` directly; callers in `DetectionPipeline` call each detector's `score()` individually.

**Detectors with additional optional methods:**
- `XGBoostDetector.explain(features: FlowFeatures) -> ExplanationResult | None`
- `TransformerAEDetector.is_trained: bool` (property)
- `IsolationForestDetector.is_trained: bool` (property)

**Score contract invariants enforced throughout:**
- Output always clipped to `[0.0, 1.0]` via `np.clip(..., 0.0, 1.0)`
- Returns `0.0` (not crash) when model not loaded
- Never raises during inference — exceptions are caught and logged

## Code Style Configuration

**Linter/Formatter:** Ruff (configured in `pyproject.toml`)
```toml
[tool.ruff]
line-length = 88
target-version = "py312"

[tool.ruff.lint]
select = ["E", "F", "I", "N", "UP"]
```

Rules enforced: `E` (pycodestyle), `F` (pyflakes), `I` (isort), `N` (pep8-naming), `UP` (pyupgrade). No `B` (bugbear) or `S` (bandit) rules.

## Comment Style

**Inline section separators** are used in longer files to divide logical blocks:
```python
# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
```

**Inline comments** on constant definitions:
```python
_MIN_WEIGHT = 0.01  # no detector ever reaches zero
_RECOVERY_RATE = 0.05   # how fast weight climbs back toward initial per TP
```

**Type: ignore comments** used sparingly for unavoidable dynamic access:
```python
pipeline._alert_callback = _on_alert  # type: ignore[attr-defined]
```

---

*Convention analysis: 2026-06-25*
