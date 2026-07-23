PYTHON ?= python3
PYTHONPYCACHEPREFIX ?= /tmp/o1c0213-pycache
FILES := assumption_crossover_controller.py o1c0213_preflight.py \
	execute_o1c0213.py test_o1c0213_preflight.py

.PHONY: all check test preflight capsule validate-only clean

all: check

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	@if command -v ruff >/dev/null 2>&1; then \
		ruff format --check --no-cache $(FILES); \
	fi
	@if command -v ruff >/dev/null 2>&1; then \
		ruff check --no-cache $(FILES); \
	fi
	@if command -v pyright >/dev/null 2>&1; then \
		pyright $(FILES); \
	fi

test: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		test_o1c0213_preflight.py

preflight: test
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		o1c0213_preflight.py --check

capsule: preflight
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		o1c0213_preflight.py --write-capsule

validate-only: check
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		execute_o1c0213.py --validate-only

clean:
	rm -rf __pycache__ .ruff_cache
