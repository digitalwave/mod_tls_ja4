# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0

# Written by ./configure. Optional: without it, the defaults below apply.
-include config.mk
# Empty without configure; otherwise, a new configuration rebuilds everything.
CONFIG = $(wildcard config.mk)

APXS      ?= apxs
CLANG     ?= clang
PYTHON    ?= python3
CPPCHECK  ?= cppcheck
WARN      ?= -Wall -Wextra
BUILD     ?= build
FUZZ_TIME ?= 60

SAN = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
      -fno-sanitize-recover=all

# Flags for the test-only modules, which apxs is too inflexible to build.
MODFLAGS = $(shell $(APXS) -q CFLAGS) $(shell $(APXS) -q EXTRA_CPPFLAGS) \
           -I$(shell $(APXS) -q INCLUDEDIR) \
           -I$(shell $(APXS) -q APR_INCLUDEDIR) \
           -I$(shell $(APXS) -q APU_INCLUDEDIR) $(WARN) -fPIC -shared \
           $(CPPFLAGS) $(LDFLAGS)

comma := ,

SRC = mod_tls_ja4.c ja4_parser.c

MODDIR = $(shell $(APXS) -q LIBEXECDIR)

all: mod_tls_ja4.la

mod_tls_ja4.la: $(SRC) ja4_parser.h $(CONFIG)
	$(APXS) -c $(patsubst %,-Wc$(comma)%,$(WARN) $(CPPFLAGS) $(CFLAGS)) \
	  $(patsubst %,-Wl$(comma)%,$(LDFLAGS)) $(SRC) -lssl -lcrypto

install: mod_tls_ja4.la
	mkdir -p "$(DESTDIR)$(MODDIR)"
	$(APXS) -S LIBEXECDIR="$(DESTDIR)$(MODDIR)" -i mod_tls_ja4.la

$(BUILD):
	mkdir -p $@

# ASan of older compilers (gcc 12 and clang 14 in Debian 12) fails at random
# during startup if the kernel randomises addresses strongly, and may then print
# "AddressSanitizer:DEADLYSIGNAL" forever. Turn that off where allowed.
NOASLR = $(shell setarch -R true 2>/dev/null && echo setarch -R)

$(BUILD)/test_parser: tests/test_parser.c ja4_parser.c ja4_parser.h $(CONFIG) | $(BUILD)
	$(CC) $(WARN) $(SAN) $(CPPFLAGS) $(LDFLAGS) -Wl,--wrap=malloc -Wl,--wrap=EVP_DigestFinal_ex \
	  -o $@ tests/test_parser.c ja4_parser.c -lcrypto

check: $(BUILD)/test_parser
	$(NOASLR) $(BUILD)/test_parser

$(BUILD)/fuzz_parser: tests/fuzz_parser.c ja4_parser.c ja4_parser.h $(CONFIG) | $(BUILD)
	$(CLANG) $(WARN) $(SAN) $(CPPFLAGS) $(LDFLAGS) -fsanitize=fuzzer -o $@ tests/fuzz_parser.c \
	  ja4_parser.c -lcrypto

fuzz: $(BUILD)/fuzz_parser
	mkdir -p $(BUILD)/corpus $(BUILD)/seeds
	$(PYTHON) tests/gen_seeds.py $(BUILD)/seeds
	$(NOASLR) $(BUILD)/fuzz_parser -max_total_time=$(FUZZ_TIME) -max_len=4096 \
	  -artifact_prefix=$(BUILD)/ $(BUILD)/corpus $(BUILD)/seeds

$(BUILD)/mod_ja4_test.so: tests/mod_ja4_test.c $(CONFIG) | $(BUILD)
	$(CC) $(MODFLAGS) -o $@ $< -lssl -lcrypto

# The real module, with calls that can be made to fail; see tests/fault.c.
$(BUILD)/mod_tls_ja4_fault.so: $(SRC) ja4_parser.h tests/fault.c $(CONFIG) | $(BUILD)
	$(CC) $(MODFLAGS) -Wl,--wrap=EVP_DigestFinal_ex \
	  -Wl,--wrap=CRYPTO_get_ex_new_index -Wl,--wrap=SSL_set_ex_data -o $@ $(SRC) \
	  tests/fault.c -lssl -lcrypto

$(BUILD)/tls12_client: tests/tls12_client.c $(CONFIG) | $(BUILD)
	$(CC) $(WARN) -g -O1 $(CPPFLAGS) $(LDFLAGS) -o $@ $< -lcrypto

integration: mod_tls_ja4.la $(BUILD)/mod_ja4_test.so \
             $(BUILD)/mod_tls_ja4_fault.so $(BUILD)/tls12_client
	APXS=$(APXS) BUILD=$(BUILD) $(PYTHON) tests/integration.py -v

$(BUILD)/mod_tls_ja4_asan.so: $(SRC) ja4_parser.h $(CONFIG) | $(BUILD)
	$(CC) $(MODFLAGS) $(SAN) -o $@ $(SRC) -lssl -lcrypto

# The same tests with a sanitized module in an ordinary httpd.
integration-asan: integration $(BUILD)/mod_tls_ja4_asan.so
	APXS=$(APXS) BUILD=$(BUILD) \
	  MODULE=$(CURDIR)/$(BUILD)/mod_tls_ja4_asan.so \
	  HTTPD_PRELOAD="$$($(CC) -print-file-name=libasan.so) $$($(CC) -print-file-name=libubsan.so)" \
	  $(NOASLR) $(PYTHON) tests/integration.py -v

test: check integration

# Static analysis, with httpd's headers but not the system's: APR's headers need
# AF_UNIX from there, and stop with #error without it. varFuncNullUB: NULL at
# the end of apr_pstrcat() is fine, POSIX defines it as a pointer.
# cppcheck before 2.11 (Debian 12) does not know --check-level.
CHECK_LEVEL = $(shell $(CPPCHECK) --check-level=exhaustive --version \
                >/dev/null 2>&1 && echo --check-level=exhaustive)

cppcheck:
	$(CPPCHECK) --enable=warning,performance,portability \
	  $(CHECK_LEVEL) --std=c11 --library=posix,openssl \
	  --inline-suppr --suppress=varFuncNullUB --error-exitcode=1 \
	  -DAF_UNIX=1 $(shell $(APXS) -q EXTRA_CPPFLAGS) \
	  -I$(shell $(APXS) -q INCLUDEDIR) -I$(shell $(APXS) -q APR_INCLUDEDIR) \
	  -I$(shell $(APXS) -q APU_INCLUDEDIR) $(SRC) $(wildcard tests/*.c)

clean:
	rm -rf $(BUILD) .libs *.o *.lo *.la *.slo tests/__pycache__

# configure itself stays: a release tarball may contain it.
distclean: clean
	rm -f config.mk config.log config.status

.PHONY: all install check fuzz integration integration-asan test cppcheck \
        clean distclean
