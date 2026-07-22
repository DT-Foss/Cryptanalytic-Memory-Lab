.PHONY: test lint typecheck write verify

PYTHON ?= python3

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest -v test_o1c0170_union.py

lint:
	ruff check generate_capsule.py test_o1c0170_union.py

typecheck:
	pyright generate_capsule.py test_o1c0170_union.py

write:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) generate_capsule.py --write

verify:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) generate_capsule.py --verify
