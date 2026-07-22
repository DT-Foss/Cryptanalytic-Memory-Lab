CADICAL_PREFIX ?= /opt/homebrew/opt/cadical
CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O3 -Wall -Wextra -Wpedantic -Werror

SOURCE := cadical_live_adaptive_core_shrinker.cpp
BINARY := cadical-live-adaptive-core-shrinker

.PHONY: all test clean

all: $(BINARY)

$(BINARY): $(SOURCE)
	$(CXX) $(CXXFLAGS) -I$(CADICAL_PREFIX)/include $< \
		$(CADICAL_PREFIX)/lib/libcadical.a -o $@

test: $(BINARY)
	PYTHONPYCACHEPREFIX=/tmp/o1c0132-pycache python3 -m py_compile test_live_reload.py
	python3 test_live_reload.py

clean:
	rm -f $(BINARY) toy_integration_result.json
