PYTHON := python3
CAPSULE := O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json
SOURCES := generate_capsule.py test_o1c0184_capsule.py

.PHONY: all check test write verify diff clean

all: check test verify diff

check:
	$(PYTHON) -m py_compile $(SOURCES)
	ruff format --check --no-cache $(SOURCES)
	ruff check --no-cache $(SOURCES)
	pyright $(SOURCES)

test:
	$(PYTHON) -m unittest -v test_o1c0184_capsule.py

write:
	$(PYTHON) generate_capsule.py --write

verify:
	$(PYTHON) generate_capsule.py --verify

diff:
	$(PYTHON) generate_capsule.py --print | diff -u $(CAPSULE) -

clean:
	rm -rf __pycache__ .pytest_cache .ruff_cache
