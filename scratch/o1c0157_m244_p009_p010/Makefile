CADICAL_PREFIX ?= /opt/homebrew/opt/cadical
CXX ?= clang++
CXXFLAGS ?= -std=c++17 -O3 -DNDEBUG -Wall -Wextra -Wpedantic -Werror

SOURCE := cadical_o1c0157_m244_p009_p010.cpp
BINARY := cadical-o1c0157-m244-p009-p010

.PHONY: all clean preflight test

all: $(BINARY)

$(BINARY): $(SOURCE)
	$(CXX) $(CXXFLAGS) -I$(CADICAL_PREFIX)/include $(SOURCE) \
		$(CADICAL_PREFIX)/lib/libcadical.a -o $(BINARY)

preflight: $(BINARY)
	PYTHONDONTWRITEBYTECODE=1 python3 o1c0157_preflight.py --validate-only >/dev/null

test: $(BINARY)
	PYTHONDONTWRITEBYTECODE=1 python3 test_o1c0157_pair_probe.py

clean:
	rm -f $(BINARY)
