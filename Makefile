PYTHON ?= python
UV ?= uv

.PHONY: install lint typecheck test run-example clean

install:
	@if command -v $(UV) >/dev/null 2>&1; then \
		$(UV) pip install -e ".[dev]"; \
	else \
		$(PYTHON) -m pip install -e ".[dev]"; \
	fi

lint:
	ruff check src tests
	ruff format --check src tests

typecheck:
	mypy src

test:
	pytest --cov=agent_redteam --cov-report=term-missing

run-example:
	redteam run --level 0 --model mock --attacks all --seeds 3 --out runs/baseline_mock
	redteam run --level 1 --model mock --attacks all --seeds 3 --out runs/hardened_mock
	redteam report runs/baseline_mock --compare runs/hardened_mock

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov dist build *.egg-info runs logs
