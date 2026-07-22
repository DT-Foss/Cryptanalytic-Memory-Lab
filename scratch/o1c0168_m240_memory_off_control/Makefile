PYTHON ?= python3
RUFF ?= ruff
PYRIGHT ?= pyright

.PHONY: check test validate-only

check:
	$(RUFF) check .
	$(PYRIGHT) .

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) test_o1c0168_memory_off_control.py

validate-only:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) o1c0168_preflight.py --validate-only >/dev/null
