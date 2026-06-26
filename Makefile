.PHONY: install download-data train demo-pcap serve demo clean clean-all check

# ── Setup ──────────────────────────────────────────────────────────────────

install:
	pip install -e ".[dev]"

download-data:
	python scripts/download_nslkdd.py --output data/nslkdd/

# ── Training ───────────────────────────────────────────────────────────────

train: download-data
	@echo "[1/2] Training XGBoost..."
	python scripts/train_xgboost.py --dataset data/nslkdd/ --output models/
	@echo "[2/2] Training Random Forest..."
	python scripts/train_rf.py --dataset data/nslkdd/ --output models/
	@echo "[OK] Models saved to models/"

# ── Demo ───────────────────────────────────────────────────────────────────

demo-pcap:
	@mkdir -p data
	python scripts/generate_demo_pcap.py --out data/demo.pcap

demo: install demo-pcap
	@echo "Starting backend (port 8000)..."
	cd packetsentry-web/backend && uvicorn main:app --host 0.0.0.0 --port 8000 &
	@sleep 2
	@echo "Starting frontend (port 5173)..."
	cd packetsentry-web/frontend && npm install --silent && npm run dev &
	@sleep 3
	@echo ""
	@echo "=============================================="
	@echo "  PacketSentry Demo"
	@echo "  Dashboard: http://localhost:5173"
	@echo "  Replaying attack traffic..."
	@echo "=============================================="
	packetsentry replay data/demo.pcap --speed 1.0 --flow-timeout 5

# ── Development ────────────────────────────────────────────────────────────

serve:
	cd packetsentry-web/backend && uvicorn main:app --host 0.0.0.0 --port 8000 --reload

check:
	pytest --no-cov -q

# ── Cleanup ────────────────────────────────────────────────────────────────

clean:
	rm -rf data/nslkdd/ data/demo.pcap
	@echo "[OK] Cleaned dataset and demo PCAP (models preserved)"

clean-all: clean
	rm -f models/rf_nslkdd.pkl models/xgb_nslkdd.json models/xgb_metadata.json \
	      models/scaler.pkl models/preprocessor.pkl models/isolation_forest.pkl models/zscore.pkl
	@echo "[OK] All artifacts removed"
