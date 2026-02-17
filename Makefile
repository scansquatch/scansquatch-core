.PHONY: install test clean format

# Default target
all: install test

install:
	uv sync

format:
	uv run black scansquatch tests

test:
	PYTHONPATH=. uv run pytest tests/test_integration.py

clean:
	rm -rf dist package package_scanner package_seeder
	rm -rf __pycache__
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type d -name ".pytest_cache" -exec rm -rf {} +
