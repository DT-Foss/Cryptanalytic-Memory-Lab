CADICAL_PREFIX ?= /opt/homebrew/opt/cadical
CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O3 -Wall -Wextra -Wpedantic -Werror

SOURCE := persistent_m244_clause_reuse.cpp
BINARY := persistent-m244-clause-reuse

.PHONY: all clean

all: $(BINARY)

$(BINARY): $(SOURCE) ../o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp
	$(CXX) $(CXXFLAGS) -I$(CADICAL_PREFIX)/include $(SOURCE) \
		$(CADICAL_PREFIX)/lib/libcadical.a -o $(BINARY)

clean:
	rm -f $(BINARY)
