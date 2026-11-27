.PHONY: install test lint run bench data review docker

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check src tests scripts

run:
	uvicorn prsentinel.api:app --reload --port 8000

bench:
	python -m prsentinel.evaluate --json data/benchmark/results.json

data:
	python scripts/generate_benchmark.py

review:
	prsentinel review --diff data/samples/example.patch --format md --offline

docker:
	docker build -t pr-sentinel .
