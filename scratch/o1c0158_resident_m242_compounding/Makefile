PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0158-pycache
FILES := o1c0158_preflight.py execute_o1c0158.py \
	toy_explicit_mask_resident.py test_o1c0158_resident.py

.PHONY: all check test validate-only clean

all: check

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	@if command -v ruff >/dev/null 2>&1; then ruff format --check --no-cache $(FILES); fi
	@if command -v ruff >/dev/null 2>&1; then ruff check --no-cache $(FILES); fi
	@if command -v pyright >/dev/null 2>&1; then pyright $(FILES); fi

test: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) test_o1c0158_resident.py

validate-only: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		o1c0158_preflight.py --validate-only >/dev/null

clean:
	rm -rf __pycache__ .ruff_cache
