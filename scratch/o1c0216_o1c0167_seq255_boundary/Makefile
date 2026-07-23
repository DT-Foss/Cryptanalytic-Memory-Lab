PYTHON ?= python3
CAPSULE := O1C0216_O1C0167_SEQ255_BOUNDARY_20260723.json

export PYTHONDONTWRITEBYTECODE := 1
.PHONY: all format-check check test capture summary emit verify

all: format-check check test verify

format-check:
	ruff format --check --no-cache generate_capsule.py test_o1c0216_capsule.py

check:
	ruff check --no-cache generate_capsule.py test_o1c0216_capsule.py
	pyright generate_capsule.py test_o1c0216_capsule.py

test:
	$(PYTHON) -m unittest -v test_o1c0216_capsule.py

capture:
	$(PYTHON) generate_capsule.py --capture-boundary

summary:
	$(PYTHON) generate_capsule.py --summary

emit:
	$(PYTHON) generate_capsule.py --emit

verify:
	test -f "$(CAPSULE)"
	$(PYTHON) generate_capsule.py --verify "$(CAPSULE)"
