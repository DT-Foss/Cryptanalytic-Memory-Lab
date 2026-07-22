.PHONY: test write verify

PYTHON ?= python3

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest -v test_o1c0160_union.py

write:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) generate_capsule.py --write

verify:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) generate_capsule.py --verify
