PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0199-pycache
FILES := generate_checkpoint.py test_o1c0199_checkpoint.py

.PHONY: all preseal check test status write verify

all: check test verify

preseal: check test status

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	ruff format --check --no-cache $(FILES)
	ruff check --no-cache $(FILES)
	pyright $(FILES)

test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m unittest -v test_o1c0199_checkpoint.py

status:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --status

write:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --write

verify:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --verify
