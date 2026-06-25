# Codebase Concerns

**Analysis Date:** 2026-06-25

---

## Train/Serve Skew

**XGBoost feature ordering mismatch (CONFIRMED RISK — HIGH):**
- Issue: Training selects 23 columns via `_TRAIN_COLS = [0, 1, 4, 5, 22, 23, 24, 25, 26, 27, 32, 33, 34, 35, 36, 37, 38, 39, 40, 2, 3, 6, 7]` (note: columns 2, 3, 6, 7 appended at the end). `to_vector()` emits features in definition order: `[duration, protocol_type, src_bytes, dst_bytes, flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, packet_count, avg_packet_size, bytes_per_second, packets_per_second, count, srv_count, dst_host_count, dst_host_srv_count, serror_rate, rerror_rate, same_srv_rate, diff_srv_rate, src_port, dst_port]`. The metadata key `feature_names` is set from `list(_FEATURE_MAP.keys())` (dict insertion order), which matches `to_vector()` order. However the actual training matrix column order follows `_TRAIN_COLS`, which reorders the 23 columns relative to the feature name list. The model was trained on column index 2 (NSL-KDD `service`) appearing at position 19 in the feature matrix, while `to_vector()` emits `flag_syn` at position 4. This is an ordering divergence that silently produces wrong SHAP attributions and degraded model performance.
- Files: `scripts/train_xgboost.py:89-90` (`_TRAIN_COLS`), `scripts/train_xgboost.py:281` (metadata `feature_names`), `packetsentry/features/extractor.py:115-124` (`to_vector()`)
- Impact: XGBoost model receives feature values in an order it was not trained on. Predictions remain plausible (tree splits on arbitrary indices) but accuracy is degraded from reported test metrics. SHAP feature names in alerts are misattributed.
- Status: Confirmed structural divergence. Not a runtime crash; silently wrong.
- Fix approach: Either reorder `to_vector()` to match `_TRAIN_COLS`, or retrain saving explicit `feature_names` in the DMatrix and reorder the runtime vector to match.

**`protocol_type` encoding divergence (CONFIRMED RISK — HIGH):**
- Issue: Training encodes `protocol_type` (NSL-KDD column 1, a categorical string: `tcp`/`udp`/`icmp`) via `hash(val) % 1000` (see `scripts/train_xgboost.py:112`). Runtime encodes it as `{6: 0, 17: 1, 1: 2}.get(proto, 3)` — values 0/1/2/3 (see `packetsentry/features/extractor.py:220`). Hash encoding of `"tcp"` is not 0, `"udp"` is not 1. The feature distributions are entirely different scales and semantics.
- Files: `scripts/train_xgboost.py:111-112`, `packetsentry/features/extractor.py:213-220`
- Impact: The model's split thresholds for column 1 (`protocol_type`) were learned on hash values (0–999). At runtime it receives 0–3. Every tree node that branches on this feature fires incorrectly.
- Status: Confirmed bug.
- Fix approach: Either encode NSL-KDD `protocol_type` to 0/1/2/3 during training (matching the runtime map), or align runtime encoding to hash-based encoding. Prefer fixing training to use integer codes.

**NSL-KDD-only columns included in `_TRAIN_COLS` (CONFIRMED RISK — HIGH):**
- Issue: `_TRAIN_COLS` includes indices 2 (`service`), 3 (`flag`/connection-state), 6 (`land`), 7 (`wrong_fragment`) — all NSL-KDD-only fields with no runtime equivalent. At runtime `to_vector()` does not emit these columns; they are replaced by runtime-computed values (`flag_syn`, `flag_ack`, etc.) at different positions. The model was trained on 4 NSL-KDD-specific columns that do not exist at inference time.
- Files: `scripts/train_xgboost.py:89-90` (`_TRAIN_COLS` indices 20–23: `2, 3, 6, 7`), `packetsentry/features/extractor.py:115-124`
- Impact: Four of the 23 feature positions carry completely different semantics at train vs. serve time. Model is partially trained on phantom features.
- Status: Confirmed structural issue.
- Fix approach: Remove NSL-KDD-only columns 2, 3, 6, 7 from `_TRAIN_COLS`. Retrain on 19 or more portable features only. Document feature alignment in metadata.

---

## Gate 1 → `features=None` Callback (CONFIRMED BUG — MED)

- Issue: When Aho-Corasick fires in `_process_flow()`, the callback is invoked as `self._alert_callback(result, None, flow.src_ip, flow.dst_ip, flow.dst_port)` — `features` is explicitly `None` (pipeline comment: "We pass None for features since ML was skipped"). In `packetsentry-web/backend/main.py:_alert_callback()` (line 107), the function signature is `(result, features, src_ip, dst_ip, dst_port)`. At line 119-124 it checks `result.explanation is not None` before accessing SHAP, but `features` itself is never accessed directly — so no `NoneType` crash occurs in the web backend callback.
- Files: `packetsentry/capture/pipeline.py:186-190`, `packetsentry-web/backend/main.py:107-157`
- Impact: No crash. However, if any future code in `_alert_callback` dereferences `features` directly (e.g., to log feature values), it will raise `AttributeError`. This is a latent risk.
- Status: Currently safe by coincidence — no crash because `features` is never dereferenced. The `Optional[FlowFeatures]` type is not declared in the callback signature (`pipeline.py:66`), creating a silent contract violation.
- Fix approach: Update `pipeline.py:66` callback type annotation to `Callable[[DecisionResult, Optional[FlowFeatures], str, str, int], None]`. Add a null-guard comment in the web backend callback.

---

## No RandomForest Training Script (RESOLVED — WAS LOW)

- Issue was: `models/rf_nslkdd.pkl` expected but no `scripts/train_rf.py` found.
- Status: `scripts/train_rf.py` EXISTS at `D:/SDE Projects/PacketSentry/scripts/train_rf.py`. Concern is resolved.
- Note: The RF script uses a separate `scaler.pkl` (`models/scaler.pkl`), distinct from `models/preprocessor.pkl` used by the pipeline. Two scaler artifacts now exist with potentially different fitted distributions.
- Files: `scripts/train_rf.py:1-8`, `packetsentry/features/preprocessor.py:159-173`

---

## Pickle Deserialization Without Integrity Verification (MED)

- Issue: `joblib.load()` is used to load `models/rf_nslkdd.pkl`, `models/scaler.pkl`, and `models/preprocessor.pkl`. No checksum, hash verification, or signature validation is performed before deserialization. Malicious or corrupted model files execute arbitrary code on load.
- Files: `packetsentry/features/preprocessor.py:168`, and corresponding load calls in `packetsentry/detection/random_forest.py` (inferred from RF detector loading `rf_nslkdd.pkl`)
- Impact: If the `models/` directory is writable by an attacker or served over an unverified path, arbitrary code execution is possible at startup. In development this is LOW risk; in a deployed multi-user environment it is HIGH.
- Status: Risk (not confirmed exploit).
- Fix approach: SHA-256 hash the model files at training time, store hashes in a sidecar file, verify on load before calling `joblib.load()`.

---

## 60-Second Detection Latency (ARCHITECTURAL — LOW)

- Issue: `DetectionPipeline` uses `flow_timeout=60.0` seconds (default). No alert fires until a flow completes or is flushed. Attacks completed within a single short flow (e.g., a SYN scan) may be detected in under a second, but persistent connections (e.g., data exfiltration) are not evaluated until 60 seconds of inactivity.
- Files: `packetsentry/capture/pipeline.py:57-72` (`flow_timeout` default), `packetsentry/features/flow_tracker.py` (timeout logic)
- Impact: Not a bug. Expected behavior. However, the 60-second delay means the UI alert feed lags real-world attacks by up to one minute. Must be communicated in documentation and UI.
- Status: Design constraint, not a defect.

---

## Preprocessor Cold-Start (MED)

- Issue: `FeaturePreprocessor` is fitted on the first 50 flows (`_pp_fit_threshold = 50`, `pipeline.py:91`). Until those 50 flows arrive, `_pp_fitted` is `False` and raw unscaled features are forwarded to Gate 2 models. XGBoost and Random Forest (tree-based, threshold splits) are unaffected. Transformer AE and GNN receive unnormalized inputs during this window, which can produce nonsensical reconstruction errors and anomaly scores.
- Files: `packetsentry/capture/pipeline.py:90-91`, `packetsentry/capture/pipeline.py:198-199` (inline check before using preprocessor)
- Impact: TAE and GNN scores for the first 50 flows are unreliable. On a quiet network (low traffic), cold-start may last minutes. Could produce false positives or suppressed detections during startup.
- Status: Confirmed risk. Low probability of exploitation but real accuracy impact.
- Fix approach: Ship a pre-fitted `preprocessor.pkl` trained on NSL-KDD alongside the XGBoost model. The pipeline already attempts to load it (`pipeline.py:76-88`) — just ensure it is generated by `train_xgboost.py`.

---

## `Settings.tsx` Hardcoded API URL (CONFIRMED BUG — MED)

- Issue: `Settings.tsx:45` hardcodes `http://localhost:8000/api/settings` as the `fetch` target. No reference to `import.meta.env.VITE_API_URL` or any environment variable. All other fetch calls in the frontend should be checked for the same pattern.
- Files: `packetsentry-web/frontend/src/screens/Settings.tsx:45`
- Impact: Settings save silently fails (caught by empty `catch` block at line 53) when the backend is not on `localhost:8000`. In production or Docker deployments the save appears to succeed (shows "SAVED!") but data is never sent to the server.
- Status: Confirmed bug. Silent failure due to swallowed exception makes it hard to diagnose.
- Fix approach: Replace with `const API_BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000";` and use `${API_BASE}/api/settings`. Add error feedback to the UI instead of silently swallowing the catch.

---

## CORS Default Restricts to Localhost (LOW in Dev, HIGH in Production)

- Issue: `main.py:64-66` defaults `CORS_ORIGINS` to `"http://localhost:5173,http://localhost:3000"` when the `CORS_ORIGINS` environment variable is absent. Any production deployment without this env var set will reject all cross-origin requests from the deployed frontend.
- Files: `packetsentry-web/backend/main.py:64-66`
- Impact: In production, API calls from any non-localhost origin fail with CORS errors. Frontend appears broken — no data loads.
- Status: Correct behavior for development; a deployment footgun for production.
- Fix approach: Document `CORS_ORIGINS` as a required env var for production in deployment docs. Consider warning on startup when `ENVIRONMENT=prod` but `CORS_ORIGINS` equals the default.

---

## IsolationForest Warmup — Silent for 500 Flows (LOW)

- Issue: `IsolationForestDetector.__init__` sets `warmup=500`. For the first 500 completed flows, `score()` returns `0.0` unconditionally. No log message is emitted when warmup begins or completes.
- Files: `packetsentry/detection/isolation_forest.py:39-77`
- Impact: IsolationForest contributes 0.0 to the ensemble weight (12% weight) for all flows during warmup. On a 1 Gbps link this might be seconds; on low-traffic networks it could be hours. No operator visibility into this state.
- Status: Design decision documented in module docstring, but not surfaced to operators.
- Fix approach: Emit a structured log at `logger.info` level when warmup completes. Expose `is_trained` status in `pipeline.stats()` output.

---

## Aho-Corasick Type Contract — `str` Patterns, `bytes` Search (CONFIRMED SAFE — LOW)

- Issue: In `pipeline.py:106-112`, YAML patterns are loaded as strings and re-encoded: `sig.encode("utf-8")` → bytes → `.decode("utf-8", errors="replace")` → passed to `add_pattern()` as `str`. The default signatures in `_DEFAULT_SIGNATURES` are `bytes` literals decoded via `.decode("utf-8", errors="replace")`. All patterns enter `add_pattern()` as `str`. `search()` is called with `payload` which is `bytes` (packet payload buffer).
- Files: `packetsentry/detection/aho_corasick.py:71-95` (`add_pattern` encodes to bytes internally via `.encode()`), `packetsentry/detection/aho_corasick.py:146-167` (`search` handles both `str | bytes` with explicit branch), `packetsentry/capture/pipeline.py:176`
- Impact: No bug. `search()` at line 164-167 handles the `bytes` input path: `raw = bytes(chr(b).lower().encode()[0] if 32 <= b < 127 else b for b in text)`. Non-ASCII bytes are passed through unchanged; the pattern trie stores lowercase ASCII bytes. This is correct for network payload matching.
- Status: Confirmed safe. The dual-type handling in `search()` works correctly. The non-ASCII passthrough (`else b`) means non-printable bytes never match patterns but are scanned without error.

---

## Two Independent Scaler Artifacts (MED)

- Issue: `scripts/train_rf.py` produces `models/scaler.pkl` (StandardScaler fitted on NSL-KDD for Random Forest). `scripts/train_xgboost.py` does not produce a scaler (XGBoost is tree-based; no scaling needed). `packetsentry/features/preprocessor.py` manages `models/preprocessor.pkl` used by the pipeline for TAE/GNN. The RF detector likely loads `models/scaler.pkl` independently. Two separate scalers fitted on different data (or the same data but independently) now coexist. If `preprocessor.pkl` and `scaler.pkl` diverge (different NSL-KDD subset, different random seed), TAE/GNN and RF operate on differently normalized inputs.
- Files: `scripts/train_rf.py:1-8`, `packetsentry/features/preprocessor.py:145-173`
- Impact: RF baseline comparison is not on the same normalized feature space as the primary pipeline. Cross-model score comparisons in the ensemble are less meaningful.
- Fix approach: Consolidate to a single scaler artifact. Have `train_rf.py` output a preprocessor-compatible file or reuse `preprocessor.pkl`.

---

## Default Admin Password Hardcoded (HIGH)

- Issue: `packetsentry-web/backend/main.py:167` defaults the admin password to `"admin"` when `PACKETSENTRY_ADMIN_PASSWORD` env var is not set: `admin_password = os.environ.get("PACKETSENTRY_ADMIN_PASSWORD", "admin")`.
- Files: `packetsentry-web/backend/main.py:167`
- Impact: Any deployment that forgets to set this env var exposes admin endpoints (capture start/stop) with a trivially guessable credential.
- Status: Confirmed security risk.
- Fix approach: Change default to `None` and raise a `RuntimeError` at startup if the env var is absent. Never ship a hardcoded fallback password.

---

## Test Coverage Gaps

**Preprocessor cold-start path:**
- What's not tested: The behavior of TAE and GNN when `_pp_fitted=False` during the first 50 flows in `DetectionPipeline`.
- Files: `packetsentry/capture/pipeline.py:198-215`
- Risk: Unnormalized inputs to neural models could silently produce extreme scores.
- Priority: Medium

**Gate 1 `features=None` propagation:**
- What's not tested: End-to-end test that verifies `_alert_callback` is safe when called with `features=None`.
- Files: `packetsentry/capture/pipeline.py:186-190`, `packetsentry-web/backend/main.py:107`
- Risk: Future callback changes may dereference `features` without a null guard.
- Priority: Medium

**Train/serve feature order:**
- What's not tested: No integration test verifies that the 23 columns produced by `to_vector()` at runtime correspond 1:1 to the column order used during XGBoost training.
- Files: `scripts/train_xgboost.py:89-90`, `packetsentry/features/extractor.py:115-124`
- Risk: Silent accuracy degradation goes undetected by all existing unit tests.
- Priority: High

---

*Concerns audit: 2026-06-25*
