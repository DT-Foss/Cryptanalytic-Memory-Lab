.PHONY: all check test scan write verify diff

PYTHON ?= python3
RESULT := O1C0178_PAID_EXACT_CORE_INVENTORY_CLOSURE_20260723.json
export PYTHONPYCACHEPREFIX := /tmp/o1c0178-pycache

all: check test verify diff

check:
	$(PYTHON) -m py_compile generate_inventory.py test_o1c0178_inventory.py
	ruff format --check --no-cache generate_inventory.py test_o1c0178_inventory.py
	ruff check --no-cache generate_inventory.py test_o1c0178_inventory.py
	pyright generate_inventory.py test_o1c0178_inventory.py

test:
	$(PYTHON) -m unittest -v test_o1c0178_inventory.py

scan:
	$(PYTHON) generate_inventory.py --scan

write:
	$(PYTHON) generate_inventory.py --write

verify:
	$(PYTHON) generate_inventory.py --verify

diff:
	$(PYTHON) generate_inventory.py --print | diff -u $(RESULT) -
