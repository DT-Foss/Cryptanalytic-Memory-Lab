PYTHON := python3
PYTHONPYCACHEPREFIX := /tmp/o1c0197-pycache
FILES := generate_discovery.py test_o1c0197_discovery.py

.PHONY: all check test status write verify

all: check test status

check:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile $(FILES)
	ruff format --check --no-cache $(FILES)
	ruff check --no-cache $(FILES)
	pyright $(FILES)

test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m unittest -v \
		test_o1c0197_discovery.py

status:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		generate_discovery.py --status >/dev/null

write:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		generate_discovery.py --write

verify:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		generate_discovery.py --verify
