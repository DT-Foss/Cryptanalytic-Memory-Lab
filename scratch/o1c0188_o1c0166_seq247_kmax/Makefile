PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0188-pycache
FILES := generate_checkpoint.py archive_verify.py test_o1c0188_checkpoint.py

.PHONY: all archive-verify check test status write verify

all: check test verify archive-verify

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	ruff format --check --no-cache $(FILES)
	ruff check --no-cache $(FILES)
	pyright $(FILES)

test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m unittest -v test_o1c0188_checkpoint.py

status:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --status

write:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --write

verify:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --verify

archive-verify:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) archive_verify.py
