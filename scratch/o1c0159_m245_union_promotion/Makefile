.PHONY: test write verify

PYTHON ?= python3

test:
	$(PYTHON) -m unittest -v test_o1c0159_union.py

write:
	$(PYTHON) generate_capsule.py --write

verify:
	$(PYTHON) generate_capsule.py --verify
