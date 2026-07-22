PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0169-pycache
FILES := analyze_o1c0169.py test_o1c0169.py
CANDIDATE := O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json
REFERENCE_CAPSULE := O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json

.PHONY: all check test reference-only write-reference-capsule candidate clean

all: check test reference-only

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	@if command -v ruff >/dev/null 2>&1; then ruff format --check --no-cache $(FILES); fi
	@if command -v ruff >/dev/null 2>&1; then ruff check --no-cache $(FILES); fi
	@if command -v pyright >/dev/null 2>&1; then pyright $(FILES); fi

test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) test_o1c0169.py

reference-only:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		analyze_o1c0169.py --reference-only >/dev/null

write-reference-capsule:
	@test ! -e $(REFERENCE_CAPSULE)
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		analyze_o1c0169.py --write-reference-capsule >/dev/null

candidate:
	@test ! -e $(CANDIDATE)
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		analyze_o1c0169.py --candidate

clean:
	rm -rf __pycache__ .ruff_cache
