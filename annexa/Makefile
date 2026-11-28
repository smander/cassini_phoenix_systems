# annexa-node: the multi-tier gates for CFDP, Sentinel-1 packets and bundles (docs/architecture.md).
# The host (macOS) and the node containers (Linux) share this folder, so each
# platform builds into its own directory.
PLAT    := $(shell uname -s)-$(shell uname -m)
B       := build/$(PLAT)
CC      ?= cc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -Isrc
SANFL   := -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -Isrc -Itests

LDLIBS  := -lm
LIBSRC  := $(sort $(shell find src -name '*.c' ! -name main.c))
TESTSRC := $(sort $(wildcard tests/test_*.c))
TESTBIN := $(TESTSRC:tests/%.c=$(B)/san/tests/%)
TOOLS   := $(patsubst tests/tools/%.c,$(B)/tools/%,$(wildcard tests/tools/*.c))

all: $(B)/annexa-node

$(B)/annexa-node: $(LIBSRC:%.c=$(B)/%.o) $(B)/src/main.o
	@$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(B)/%.o: %.c $(wildcard src/*/*.h) | dirs
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) -c -o $@ $<

$(B)/san/%.o: %.c $(wildcard src/*/*.h) tests/t.h | dirs
	@mkdir -p $(dir $@)
	@$(CC) $(SANFL) -c -o $@ $<

$(B)/san/tests/%: $(B)/san/tests/%.o $(LIBSRC:%.c=$(B)/san/%.o)
	@mkdir -p $(dir $@)
	@$(CC) $(SANFL) -o $@ $^ $(LDLIBS)

$(B)/tools/%: tests/tools/%.c $(LIBSRC:%.c=$(B)/%.o)
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

dirs:
	@mkdir -p $(B) build/tmp

# generated Sentinel-1 packet files for the stream gate's tests (not committed)
build/tmp/s1/manifest.json: ../prepare/s1packets.py | dirs
	@python3 ../prepare/s1packets.py fixtures --dir build/tmp/s1 --packets 700 --small > /dev/null

# a stream larger than the gate's read buffer, whose 14-bit sequence count wraps
build/tmp/s1big/manifest.json: ../prepare/s1packets.py | dirs
	@python3 ../prepare/s1packets.py fixtures --dir build/tmp/s1big --packets 5000 --small --start 16000 \
	    --only good,duplicate,junk_gap,truncated_file > /dev/null

# CFDP transfers whose cargo is 12 real Sentinel-1 packets (tests/fixtures/s1real)
build/tmp/cfdp/manifest.json: ../prepare/cfdp_pdus.py tests/fixtures/s1real/excerpt-vv.dat | dirs
	@python3 ../prepare/cfdp_pdus.py fixtures --dir build/tmp/cfdp --cargo tests/fixtures/s1real/excerpt-vv.dat --packets 12 > /dev/null

test: $(TESTBIN) $(B)/annexa-node $(TOOLS) build/tmp/s1/manifest.json build/tmp/s1big/manifest.json build/tmp/cfdp/manifest.json
	@set -e; for t in $(TESTBIN); do $$t; done
	@sh tests/cli.sh
	@sh tests/gate_loop.sh
	@sh tests/cfdpd_loop.sh

clean:
	rm -rf $(B) build/tmp

.PHONY: all test clean dirs
.SECONDARY:
