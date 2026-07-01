.PHONY: help install dev test cov lint fmt typecheck serve web clean

help:        ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

install:     ## Install the package (core only, zero deps)
	pip install -e .

dev:         ## Install with dev + all optional extras
	pip install -e ".[dev,all]"

test:        ## Run the test suite
	pytest

cov:         ## Run tests with coverage report
	pytest --cov=src/osint --cov-report=term-missing --cov-report=html

lint:        ## Lint with ruff
	ruff check src tests

fmt:         ## Auto-format with ruff
	ruff format src tests

typecheck:   ## Type-check the core
	mypy src/osint/core

serve:       ## Start the REST API
	python -m osint serve

web:         ## Open the web console (needs `make serve` running)
	python -m webbrowser apps/web/index.html

clean:       ## Remove caches and build artifacts
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage build dist
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
