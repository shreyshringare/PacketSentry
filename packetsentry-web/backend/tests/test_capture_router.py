"""Tests for capture router correctness."""
import sys
import os


def test_pipeline_ingest_method_exists() -> None:
    """DetectionPipeline must have ingest (the correct method name)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../.."))
    from packetsentry.capture.pipeline import DetectionPipeline
    pipeline = DetectionPipeline()
    assert hasattr(pipeline, "ingest"), "DetectionPipeline.ingest not found"


def test_scapy_to_parsed_importable() -> None:
    """scapy_to_parsed must be importable from packetsentry.capture.live."""
    from packetsentry.capture.live import scapy_to_parsed
    assert callable(scapy_to_parsed)
