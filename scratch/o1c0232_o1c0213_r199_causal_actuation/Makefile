.PHONY: all verify test lint status

PYTHON := python3
PYTHON_ENV := PYTHONDONTWRITEBYTECODE=1

all: verify test

verify:
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --verify

test:
	$(PYTHON_ENV) $(PYTHON) -m unittest -v test_o1c0232_capsule.py

lint:
	ruff check --no-cache generate_capsule.py materialize_sealed.py test_o1c0232_capsule.py
	$(PYTHON_ENV) pyright generate_capsule.py materialize_sealed.py test_o1c0232_capsule.py

status:
	$(PYTHON_ENV) $(PYTHON) generate_capsule.py --status
