PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0163-pycache
FILES := generate_capsule.py test_o1c0163_geometry.py

.PHONY: all check test capsule clean

all: check test capsule

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	@if command -v ruff >/dev/null 2>&1; then ruff format --check --no-cache $(FILES); fi
	@if command -v ruff >/dev/null 2>&1; then ruff check --no-cache $(FILES); fi
	@if command -v pyright >/dev/null 2>&1; then pyright $(FILES); fi

test: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) test_o1c0163_geometry.py

capsule: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_capsule.py --check

clean:
	rm -rf __pycache__ .ruff_cache
