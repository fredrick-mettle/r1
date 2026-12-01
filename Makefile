PY ?= python
VENV ?= .venv
BIN := $(VENV)/bin
RUNS ?= runs

.PHONY: help install test lint fmt demo report clean

help:
	@echo "install  - editable install with device + dev extras"
	@echo "test     - run the offline test suite"
	@echo "lint     - ruff check + format check"
	@echo "fmt      - ruff format"
	@echo "demo     - build a synthetic run (no device) and print the report path"
	@echo "report   - render the newest run"
	@echo "clean    - remove caches (keeps $(RUNS)/)"

install:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install -U pip
	$(BIN)/pip install -e '.[device,dev]'

test:
	$(BIN)/pytest

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

fmt:
	$(BIN)/ruff format .
	$(BIN)/ruff check . --fix

demo:
	$(BIN)/ioslab --runs-dir $(RUNS) demo

report:
	$(BIN)/ioslab --runs-dir $(RUNS) report

clean:
	rm -rf .pytest_cache .ruff_cache **/__pycache__ *.egg-info build dist
