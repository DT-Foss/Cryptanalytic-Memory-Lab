CADICAL_PREFIX ?= /opt/homebrew/opt/cadical
CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O3 -Wall -Wextra -Wpedantic -Werror
PYTHON ?= python3
PYTHONPYCACHEPREFIX ?= /tmp/o1c0210-pycache

GENERATOR := generate_native.py
SOURCE := explicit_mask_resident_crossover.cpp
HEADER := assumption_feed_crossover.hpp
BINARY := explicit-mask-resident-crossover
UNIT_SOURCE := test_assumption_feed_crossover.cpp
UNIT_BINARY := test-assumption-feed-crossover
BASE_SOURCE := ../o1c0156_explicit_mask_resident/explicit_mask_resident_v2.cpp
EMBEDDED_SOURCE := ../o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp
PYTHON_SOURCES := generate_native.py preflight_plan.py test_isolation.py

.PHONY: all generate native unit check test isolation-test plan capsule clean

all: native unit

generate: $(SOURCE)

$(SOURCE): $(GENERATOR) $(HEADER) $(BASE_SOURCE)
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) $(GENERATOR)

native: $(BINARY)

$(BINARY): $(SOURCE) $(HEADER) $(EMBEDDED_SOURCE)
	$(CXX) $(CXXFLAGS) -I. -I$(CADICAL_PREFIX)/include $(SOURCE) \
		$(CADICAL_PREFIX)/lib/libcadical.a -o $(BINARY)

unit: $(UNIT_BINARY)

$(UNIT_BINARY): $(UNIT_SOURCE) $(HEADER)
	$(CXX) $(CXXFLAGS) -I. $(UNIT_SOURCE) -o $(UNIT_BINARY)

check: all
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) -m py_compile \
		$(PYTHON_SOURCES)
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) $(GENERATOR) --check
	@if command -v ruff >/dev/null 2>&1; then \
		ruff format --check --no-cache $(PYTHON_SOURCES); \
	fi
	@if command -v ruff >/dev/null 2>&1; then \
		ruff check --no-cache $(PYTHON_SOURCES); \
	fi
	@if command -v pyright >/dev/null 2>&1; then \
		pyright $(PYTHON_SOURCES); \
	fi

test: check
	./$(UNIT_BINARY)
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) preflight_plan.py --check

isolation-test:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) test_isolation.py

plan:
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) preflight_plan.py

capsule: test isolation-test
	PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX) $(PYTHON) \
		preflight_plan.py --write-capsule

clean:
	rm -f $(SOURCE) $(BINARY) $(UNIT_BINARY)
	rm -rf __pycache__ .ruff_cache
