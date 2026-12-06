.PHONY: help install lint typecheck test eval self-scan build clean

PYTHON ?= python3

help:
	@echo "mcpsheriff developer targets:"
	@echo "  make install    - Install package in editable mode with dev extras"
	@echo "  make lint       - Run ruff linter across the repository"
	@echo "  make typecheck  - Run mypy --strict across mcpsheriff/"
	@echo "  make test       - Run pytest with >=85% coverage gate"
	@echo "  make eval       - Run empirical false-positive / true-positive evals"
	@echo "  make self-scan  - Dogfood mcpsheriff against its own MCP server & repo"
	@echo "  make build      - Build wheel/sdist and validate with twine check"
	@echo "  make clean      - Remove build, cache, and coverage artifacts"

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	$(PYTHON) -m ruff check .

typecheck:
	$(PYTHON) -m mypy --strict mcpsheriff

test:
	$(PYTHON) -m pytest --cov=mcpsheriff --cov-report=term-missing --cov-fail-under=85

eval:
	$(PYTHON) evals/run_evals.py

self-scan:
	$(PYTHON) -m mcpsheriff scan --no-global --fail-on high
	$(PYTHON) -m mcpsheriff run -- $(PYTHON) -m mcpsheriff mcp-serve

build:
	$(PYTHON) -m build
	$(PYTHON) -m twine check dist/*

clean:
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov *.egg-info
