.PHONY: help install setup train serve test clean docker-build docker-up docker-down deploy

# Default target
help:
	@echo "Enterprise IDS/IPS System - Available Commands:"
	@echo ""
	@echo "Development:"
	@echo "  make install         - Install Python dependencies"
	@echo "  make setup           - Setup development environment"
	@echo "  make datasets        - Download and prepare datasets"
	@echo "  make train           - Train all ML models"
	@echo "  make serve           - Start local development servers"
	@echo "  make test            - Run all tests"
	@echo ""
	@echo "Docker:"
	@echo "  make docker-build    - Build all Docker images"
	@echo "  make docker-up       - Start all services"
	@echo "  make docker-down     - Stop all services"
	@echo "  make docker-logs     - View logs"
	@echo ""
	@echo "Deployment:"
	@echo "  make deploy-k8s      - Deploy to Kubernetes"
	@echo "  make deploy-staging  - Deploy to staging environment"
	@echo "  make deploy-prod     - Deploy to production"
	@echo ""
	@echo "Utilities:"
	@echo "  make clean           - Clean temporary files"
	@echo "  make lint            - Run code linters"
	@echo "  make format          - Format code"
	@echo "  make docs            - Generate documentation"

# Development commands
install:
	pip install --upgrade pip
	pip install -r requirements.txt
	pip install -e .

setup: install
	python scripts/setup_environment.py
	pre-commit install

datasets:
	python scripts/setup_datasets.py --download-all
	python scripts/validate_datasets.py

train:
	python scripts/train_models.py --config config/training.yaml
	python src/gan/trainer.py --epochs 100
	python src/rl/train_agent.py --timesteps 1000000

serve:
	uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000 &
	cd ui && npm start

test:
	pytest tests/unit/ -v --cov=src --cov-report=html
	pytest tests/integration/ -v
	pytest tests/e2e/ -v --slow

# Docker commands
docker-build:
	docker-compose build

docker-up:
	docker-compose up -d
	@echo "Waiting for services to start..."
	@sleep 10
	@docker-compose ps

docker-up-all:
	docker-compose --profile training --profile monitoring --profile logging up -d

docker-down:
	docker-compose down

docker-down-all:
	docker-compose --profile training --profile monitoring --profile logging down -v

docker-logs:
	docker-compose logs -f

docker-restart:
	docker-compose restart

# Deployment commands
deploy-k8s:
	kubectl create namespace ids-ips || true
	helm upgrade --install ids-ips deployment/helm/ids-ips \
		--namespace ids-ips \
		--values deployment/helm/ids-ips/values.yaml

deploy-staging:
	helm upgrade --install ids-ips deployment/helm/ids-ips \
		--namespace ids-ips-staging \
		--values deployment/helm/ids-ips/values-staging.yaml

deploy-prod:
	@echo "⚠️  Deploying to PRODUCTION"
	@read -p "Are you sure? [y/N] " -n 1 -r; \
	if [[ $$REPLY =~ ^[Yy]$$ ]]; then \
		helm upgrade --install ids-ips deployment/helm/ids-ips \
			--namespace ids-ips-prod \
			--values deployment/helm/ids-ips/values-prod.yaml; \
	fi

# Utility commands
clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	find . -type d -name ".pytest_cache" -exec rm -rf {} +
	find . -type d -name ".coverage" -exec rm -rf {} +
	rm -rf htmlcov/
	rm -rf dist/
	rm -rf build/

lint:
	flake8 src/ tests/
	pylint src/
	mypy src/
	black --check src/ tests/

format:
	black src/ tests/
	isort src/ tests/

docs:
	cd docs && make html
	sphinx-build -b html docs/ docs/_build/

# Monitoring
monitor:
	docker-compose --profile monitoring up -d prometheus grafana
	@echo "Prometheus: http://localhost:9090"
	@echo "Grafana: http://localhost:3001 (admin/admin)"

logs:
	docker-compose --profile logging up -d elasticsearch kibana logstash
	@echo "Kibana: http://localhost:5601"

# Model management
export-models:
	python scripts/export_models.py --format onnx
	python scripts/export_models.py --format tensorflow

benchmark:
	python scripts/benchmark.py --dataset NSL-KDD --output reports/benchmark_results.json
	python scripts/performance_test.py --load 10000

# Database
db-migrate:
	alembic upgrade head

db-rollback:
	alembic downgrade -1

db-reset:
	docker-compose down -v
	docker-compose up -d postgres
	sleep 5
	alembic upgrade head
	python scripts/seed_database.py

# Security
security-scan:
	trivy image ids-ips:latest
	bandit -r src/
	safety check

generate-certs:
	python scripts/generate_certificates.py --ca-name "IDS-IPS-CA" --output certs/

# CI/CD helpers
ci-test:
	pytest tests/ -v --junitxml=reports/junit.xml --cov=src --cov-report=xml

ci-build:
	docker build -f deployment/docker/backend.Dockerfile -t ids-backend:${CI_COMMIT_SHA} .
	docker build -f deployment/docker/trainer.Dockerfile -t ids-trainer:${CI_COMMIT_SHA} .

ci-push:
	docker push ids-backend:${CI_COMMIT_SHA}
	docker push ids-trainer:${CI_COMMIT_SHA}

# Quick start
quickstart: docker-build docker-up
	@echo ""
	@echo "🎉 IDS/IPS System Started!"
	@echo ""
	@echo "Services:"
	@echo "  - Frontend:  http://localhost:3000"
	@echo "  - Backend:   http://localhost:8000"
	@echo "  - API Docs:  http://localhost:8000/docs"
	@echo "  - Database:  localhost:5432"
	@echo ""
	@echo "Next steps:"
	@echo "  1. Load datasets: make datasets"
	@echo "  2. Train models: make train"
	@echo "  3. Run tests: make test"
	@echo ""
