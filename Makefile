CC ?= cc
CFLAGS ?= -O2 -g
ALL_CFLAGS = $(CFLAGS) -std=c11 -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion -Iinclude
BUILD ?= build
OBJS = $(patsubst src/%.c,$(BUILD)/%.o,$(wildcard src/*.c))

all: $(BUILD)/libapfs.a $(if $(wildcard tools/apfs.c),$(BUILD)/apfs)

$(BUILD)/%.o: src/%.c include/apfs.h src/internal.h
	@mkdir -p $(BUILD)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(BUILD)/libapfs.a: $(OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(BUILD)/apfs: tools/apfs.c $(BUILD)/libapfs.a
	$(CC) $(ALL_CFLAGS) $^ -o $@ $(LDFLAGS)

check: all
	sh tests/run.sh $(BUILD)/apfs

clean:
	rm -rf $(BUILD)

.PHONY: all check clean
