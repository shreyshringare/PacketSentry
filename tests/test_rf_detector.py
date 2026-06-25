"""Tests for RandomForestDetector."""
import pytest
from pathlib import Path


def _feat_attack():
    """Port scan feature vector — obvious attack pattern."""
    from packetsentry.features.extractor import FlowFeatures
    return FlowFeatures(
        duration=0.001, protocol_type=0, src_bytes=40, dst_bytes=0,
        flag_syn=1, flag_ack=0, flag_fin=0, flag_rst=0, flag_psh=0,
        packet_count=1, avg_packet_size=40.0,
        bytes_per_second=40000.0, packets_per_second=1000.0,
        count=100, srv_count=1, dst_host_count=100, dst_host_srv_count=1,
        serror_rate=1.0, rerror_rate=0.0, same_srv_rate=0.01, diff_srv_rate=0.99,
        src_port=54321, dst_port=22,
    )


def test_random_forest_score_returns_zero_when_no_model() -> None:
    """RF must return 0.0 gracefully when pkl missing."""
    from packetsentry.detection.random_forest import RandomForestDetector
    rf = RandomForestDetector(model_path="/nonexistent/rf.pkl")
    assert rf.score(_feat_attack()) == pytest.approx(0.0)


def test_random_forest_scores_nonzero_on_attack_features() -> None:
    """RandomForestDetector must return >0.3 for port scan features after training."""
    if not Path("models/rf_nslkdd.pkl").exists():
        pytest.skip("rf_nslkdd.pkl not trained yet — run scripts/train_rf.py")

    from packetsentry.detection.random_forest import RandomForestDetector
    rf = RandomForestDetector()
    assert rf._loaded, "RF model failed to load"

    score = rf.score(_feat_attack())
    assert 0.0 <= score <= 1.0
    assert score > 0.3, f"Expected RF to flag port scan pattern, got score={score}"
