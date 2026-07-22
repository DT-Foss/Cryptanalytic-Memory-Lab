CADICAL_PREFIX ?= /opt/homebrew/opt/cadical
CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O3 -Wall -Wextra -Wpedantic -Werror

SOURCE := explicit_mask_resident.cpp
BINARY := explicit-mask-resident
PYTHON := python3

.PHONY: all check test clean

all: $(BINARY)

$(BINARY): $(SOURCE) ../o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp
	$(CXX) $(CXXFLAGS) -I$(CADICAL_PREFIX)/include $(SOURCE) \
		$(CADICAL_PREFIX)/lib/libcadical.a -o $(BINARY)

check: $(BINARY)
	PYTHONPYCACHEPREFIX=/tmp/o1c0156-pycache $(PYTHON) -m py_compile *.py
	@if command -v ruff >/dev/null 2>&1; then ruff format --check --no-cache *.py; fi
	@if command -v ruff >/dev/null 2>&1; then ruff check --no-cache *.py; fi
	@if command -v pyright >/dev/null 2>&1; then pyright *.py; fi

test: check
	PYTHONPYCACHEPREFIX=/tmp/o1c0156-pycache $(PYTHON) test_explicit_mask_resident.py

clean:
	rm -f $(BINARY) O1C0156_EXPLICIT_MASK_PREFLIGHT.json
