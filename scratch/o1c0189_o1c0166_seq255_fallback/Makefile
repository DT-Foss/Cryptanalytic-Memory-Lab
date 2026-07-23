PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0189-pycache
FILES := generate_checkpoint.py test_o1c0189_skeleton.py

.PHONY: all check test status validate-provisional-ancestor-offline validate-o1c0188-parent validate-natural-r255-bounded write verify

all: check test status validate-provisional-ancestor-offline validate-o1c0188-parent validate-natural-r255-bounded verify

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	ruff format --check --no-cache $(FILES)
	ruff check --no-cache $(FILES)
	pyright $(FILES)

test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m unittest -v test_o1c0189_skeleton.py

status:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --status

validate-provisional-ancestor-offline:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --validate-provisional-ancestor-offline

validate-o1c0188-parent:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --validate-o1c0188-parent

validate-natural-r255-bounded:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --validate-natural-r255-bounded

write:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --write

verify:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) generate_checkpoint.py --verify
