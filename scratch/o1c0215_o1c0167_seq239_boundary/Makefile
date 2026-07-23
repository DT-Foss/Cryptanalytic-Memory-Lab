PYTHON ?= python3
CAPSULE := O1C0215_O1C0167_SEQ239_BOUNDARY_20260723.json
FILES := generate_capsule.py test_o1c0215_capsule.py

export PYTHONDONTWRITEBYTECODE := 1
export PYTHONPYCACHEPREFIX := /tmp/o1c0215-pycache

.PHONY: all check test summary emit verify

all: check test verify

check:
	$(PYTHON) -m py_compile $(FILES)
	ruff format --check --no-cache $(FILES)
	ruff check --no-cache $(FILES)
	pyright $(FILES)

test:
	$(PYTHON) -m unittest -v test_o1c0215_capsule.py

summary:
	$(PYTHON) generate_capsule.py --summary

emit:
	$(PYTHON) generate_capsule.py --emit

verify:
	test -f "$(CAPSULE)"
	$(PYTHON) generate_capsule.py --verify "$(CAPSULE)"
