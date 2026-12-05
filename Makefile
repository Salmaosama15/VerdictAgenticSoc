.PHONY: install lint test
install:
	pip install -r requirements.txt -r requirements-dev.txt
lint:
	ruff check src tests
test:
	pytest -q
