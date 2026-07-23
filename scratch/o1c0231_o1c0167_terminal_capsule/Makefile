PYTHON := python3
CAPSULE := O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json
SOURCES := generate_capsule.py materialize_sealed.py test_o1c0231_capsule.py
PYTHON_ENV := PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/tmp/o1c0231-pycache

.PHONY: all check materialize test write verify diff status clean

all: check test verify diff

check:
	$(PYTHON_ENV) $(PYTHON) -m py_compile $(SOURCES)
	ruff format --check --no-cache $(SOURCES)
	ruff check --no-cache $(SOURCES)
	pyright $(SOURCES)

materialize:
	$(PYTHON_ENV) $(PYTHON) materialize_sealed.py

test: materialize
	$(PYTHON_ENV) $(PYTHON) -m pytest -q -p no:cacheprovider test_o1c0231_capsule.py

write:
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --write

verify: materialize
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --verify

diff: materialize
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --print | diff -u "$(CAPSULE)" -

status:
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --status

clean:
	rm -rf __pycache__ .pytest_cache .ruff_cache /tmp/o1c0231-pycache
