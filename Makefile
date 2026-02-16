.PHONY: install test clean build-lambda format

# Default target
all: install test build-lambda

install:
	uv sync

format:
	uv run black scansquatch tests

test:
	PYTHONPATH=. uv run pytest tests/test_integration.py

clean:
	rm -rf dist package
	rm -rf __pycache__
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type d -name ".pytest_cache" -exec rm -rf {} +

build-lambda: clean
	mkdir -p dist package
	# Export production dependencies
	uv export --no-dev --format requirements-txt > dist/requirements.txt
	# Install dependencies to package directory
	uv pip install -r dist/requirements.txt --target package
	# Copy application code
	cp -r scansquatch package/
	# Zip it up
	cd package && zip -r ../dist/lambda_function.zip .
	@echo "Lambda deployment package created at dist/lambda_function.zip"
