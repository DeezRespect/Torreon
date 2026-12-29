.PHONY: install check lint type test docs sample clean

install:
	pip install -e ".[dev]"

check: lint type test

lint:
	ruff check src tests examples tools
	ruff format --check src tests examples tools

type:
	mypy src

test:
	pytest --cov=torreon --cov-report=term-missing

docs:
	python tools/gen_checks_doc.py

sample:
	python examples/demo_report.py

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage out
