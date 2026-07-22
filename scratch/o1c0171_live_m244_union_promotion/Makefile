.PHONY: test write verify lint

PYTHON ?= python3

test:
	$(PYTHON) -m unittest -v test_o1c0171_union.py

write:
	$(PYTHON) generate_capsule.py --write

verify:
	$(PYTHON) generate_capsule.py --verify

lint:
	ruff check generate_capsule.py test_o1c0171_union.py
	pyright generate_capsule.py test_o1c0171_union.py
