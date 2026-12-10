CC      ?= gcc
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -std=gnu11 -fPIC
BUILD   := build
LIB     := $(BUILD)/libshadowterm_core.so
SRC     := core/system.c core/network.c core/integrity.c

.PHONY: all core test clean

all: core

core: $(LIB)

$(LIB): $(SRC) core/core.h
	mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -shared -o $@ $(SRC)

test: core
	python -m pytest -q

clean:
	rm -rf $(BUILD) .pytest_cache
