# ==============================================================================
# Makefile: Temporal Anomaly & Threat Detector for Cloud Workloads
# ==============================================================================

PYTHON ?= python

.PHONY: help install test lint typecheck security ci api dashboard docker-up docker-down benchmark clean

help:
	@echo "Available targets for CloudPulse:"
	@echo "  make install             - Install all production & test dependencies"
	@echo "  make test                - Run complete pytest test suite"
	@echo "  make lint                - Run Ruff linter checks"
	@echo "  make typecheck           - Run Mypy static type verification"
	@echo "  make security            - Run Bandit SAST security scan"
	@echo "  make ci                  - Run full local DevSecOps CI gate"
	@echo "  make api                 - Launch FastAPI detection backend on :8000"
	@echo "  make dashboard           - Launch Streamlit live visualizer on :8501"
	@echo "  make docker-up           - Build and start full stack in Docker Compose"
	@echo "  make docker-down         - Stop and remove Docker Compose containers"
	@echo "  make benchmark-latency   - Profile pipeline component latencies"
	@echo "  make benchmark-accuracy  - Evaluate multi-vector threat detection accuracy"
	@echo "  make clean               - Clean temporary build, cache, and log files"

install:
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt

test:
	$(PYTHON) -m pytest tests/ -v

lint:
	$(PYTHON) -m ruff check api engine ingest observability cloud dashboard tests

typecheck:
	$(PYTHON) -m mypy api engine ingest observability cloud --ignore-missing-imports

security:
	$(PYTHON) -m bandit -c pyproject.toml -r api engine ingest observability cloud dashboard -ll

ci: lint typecheck security test

api:
	$(PYTHON) -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload

dashboard:
	$(PYTHON) -m streamlit run dashboard/app.py --server.port 8501

docker-up:
	docker compose -f docker/docker-compose.yml up --build -d

docker-down:
	docker compose -f docker/docker-compose.yml down -v

benchmark-latency:
	$(PYTHON) -m benchmarks.benchmark_pipeline --batch-size 500 --iterations 10

benchmark-accuracy:
	$(PYTHON) -m benchmarks.benchmark_accuracy --events 400

benchmark-enterprise:
	$(PYTHON) -m benchmarks.benchmark_enterprise --log-count 300 --iterations 5

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	find . -type f -name "*.log" -delete 2>/dev/null || true
