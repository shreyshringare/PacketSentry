"""Train Random Forest baseline on NSL-KDD dataset.

Usage:
    python scripts/train_rf.py
    python scripts/train_rf.py --dataset data/nslkdd/ --output models/

Outputs:
    models/rf_nslkdd.pkl    Trained RandomForestClassifier
    models/scaler.pkl       StandardScaler fitted on training data
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

import joblib
import numpy as np
import typer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.preprocessing import StandardScaler

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------
# Feature alignment: to_vector() position → NSL-KDD column index
# None means the field has no NSL-KDD equivalent → pad with 0.0
# -----------------------------------------------------------------------
_FEATURE_MAP: dict[str, int | None] = {
    "duration":           0,
    "protocol_type":      1,
    "src_bytes":          4,
    "dst_bytes":          5,
    "flag_syn":           None,
    "flag_ack":           None,
    "flag_fin":           None,
    "flag_rst":           None,
    "flag_psh":           None,
    "packet_count":       None,
    "avg_packet_size":    None,
    "bytes_per_second":   None,
    "packets_per_second": None,
    "count":              22,
    "srv_count":          23,
    "dst_host_count":     32,
    "dst_host_srv_count": 33,
    "serror_rate":        25,
    "rerror_rate":        27,
    "same_srv_rate":      24,
    "diff_srv_rate":      26,
    "src_port":           None,
    "dst_port":           None,
}

_TRAIN_COLS: list[int | None] = list(_FEATURE_MAP.values())
_PROTO_ENCODE: dict[str, int] = {"tcp": 0, "udp": 1, "icmp": 2}
_NORMAL_LABEL = "normal"


def _load_nslkdd(path: Path) -> tuple[np.ndarray, np.ndarray]:
    """Load NSL-KDD .txt file → (X, y) with binary labels."""
    rows_X, rows_y = [], []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split(",")
            if len(parts) < 42:
                continue
            label = parts[41].strip().rstrip(".")
            row_str = parts[:41]

            selected = []
            for col in _TRAIN_COLS:
                if col is None:
                    selected.append(0.0)
                elif col == 1:
                    selected.append(float(_PROTO_ENCODE.get(row_str[col].strip(), 3)))
                else:
                    try:
                        selected.append(float(row_str[col]))
                    except (ValueError, IndexError):
                        selected.append(0.0)

            rows_X.append(selected)
            rows_y.append(0 if label == _NORMAL_LABEL else 1)

    return np.array(rows_X, dtype=np.float32), np.array(rows_y, dtype=np.int32)


app = typer.Typer(help="Train Random Forest baseline on NSL-KDD dataset.")


@app.command()
def main(
    dataset: Path = typer.Option(Path("data/nslkdd"), "--dataset", help="NSL-KDD directory"),
    output: Path = typer.Option(Path("models"), "--output", help="Output directory for .pkl files"),
) -> None:
    """Train RandomForest on NSL-KDD and save model + scaler."""
    output.mkdir(exist_ok=True)
    train_path = dataset / "KDDTrain+.txt"
    test_path = dataset / "KDDTest+.txt"

    if not train_path.exists():
        logger.error("Training file not found: %s", train_path)
        raise SystemExit(1)

    logger.info("Loading NSL-KDD training data...")
    X_train, y_train = _load_nslkdd(train_path)
    logger.info(
        "Loaded %d rows. Normal: %d  Attack: %d",
        len(X_train), (y_train == 0).sum(), (y_train == 1).sum(),
    )

    logger.info("Fitting StandardScaler...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)

    logger.info("Training RandomForest (200 trees, n_jobs=-1)...")
    t0 = time.time()
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    rf.fit(X_train_scaled, y_train)
    elapsed = time.time() - t0
    logger.info("Training done in %.1fs", elapsed)

    # Evaluate on test set
    if test_path.exists():
        X_test, y_test = _load_nslkdd(test_path)
        X_test_scaled = scaler.transform(X_test)
        y_pred = rf.predict(X_test_scaled)
        y_prob = rf.predict_proba(X_test_scaled)[:, 1]
        auc = roc_auc_score(y_test, y_prob)
        logger.info("Test AUC: %.4f", auc)
        print(classification_report(y_test, y_pred, target_names=["normal", "attack"]))

    rf_path = output / "rf_nslkdd.pkl"
    scaler_path = output / "scaler.pkl"
    joblib.dump(rf, rf_path)
    joblib.dump(scaler, scaler_path)
    logger.info("Saved model → %s", rf_path)
    logger.info("Saved scaler → %s", scaler_path)


if __name__ == "__main__":
    app()
