# host.mk - host build of the portable code, unit tests and fuzz targets.
# Runs on any Linux with gcc or clang; needs no QNX licence (tab 10).
#
#   make -f host.mk [CC=clang] [WERROR=1] [SANITIZE=address,undefined] all
#   make -f host.mk test        run every unit test, results in build/test-results/
#                               (objects go to build/host-<cc>-<sanitize>/)
#   make -f host.mk coverage    gcc + gcov line coverage of lib/, svc/, host/ and apps/ (gate: 80%)
#   make -f host.mk fuzz        libFuzzer targets (clang only), in build/fuzz/
#
# SPDX-License-Identifier: Apache-2.0

CC       ?= cc
WERROR   ?= 1
SANITIZE ?= none
COVERAGE ?= 0
# One build directory per compiler and sanitizer setting, so switching
# CC or SANITIZE never reuses objects built with other flags.
comma    := ,
BUILD    ?= build/host-$(notdir $(CC))-$(subst $(comma),+,$(SANITIZE))$(if $(filter 1,$(COVERAGE)),-cov)

WARN := -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wshadow -Wstrict-prototypes \
        -Wmissing-prototypes -Wcast-qual -Wvla
ifeq ($(WERROR),1)
WARN += -Werror
endif

# The apps' cores (M11); their main.c and *_qnx.c files are QNX-only and
# are built by apps/apps.mk.
APP_INC := -Iapps/common -Iapps/malapp -Iapps/flooder -Iapps/crasher -Iapps/gbctl

CFLAGS  := -std=c11 -D_POSIX_C_SOURCE=200809L -O1 -g $(WARN) -Iinclude -Isvc/keyd -Isvc/vaultd -Isvc/auditd -Isvc/sentryd -Isvc/canaryd -Isvc/gbmaint -Ihost/gbverify -Ihost/gbcarve -Ihost/gbconsole \
           $(APP_INC) -fno-common \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2
# The same tests built with qcc for the QNX target (round 4, step 3). QNX
# 8.0 declares fstatvfs() and f_basetype (gbfsync.h) only under _QNX_SOURCE,
# which -std=c11 and _POSIX_C_SOURCE turn off; the svc/*/*.mk builds set it
# the same way.
ifneq ($(findstring qcc,$(CC)),)
CFLAGS  += -D_QNX_SOURCE
endif
LDFLAGS :=
ifneq ($(SANITIZE),none)
CFLAGS  += -fsanitize=$(SANITIZE) -fno-omit-frame-pointer -fno-sanitize-recover=all
LDFLAGS += -fsanitize=$(SANITIZE)
endif
ifeq ($(COVERAGE),1)
CFLAGS  := $(filter-out -O1 -D_FORTIFY_SOURCE=2,$(CFLAGS)) -O0 --coverage
LDFLAGS += --coverage
endif

# Unity is third-party: build it without our stricter warnings.
UNITY_CFLAGS := -std=c11 -O1 -g -Ithird_party/unity -DUNITY_INCLUDE_DOUBLE
ifneq ($(SANITIZE),none)
UNITY_CFLAGS += -fsanitize=$(SANITIZE)
endif

LIB_SRC := lib/gbproto/gbproto.c lib/gbproto/gbproto_check.c lib/gbrm/gbrm_acl.c \
           lib/gbcrypto/gbcrypto.c lib/gbsvc/gbsvc.c svc/keyd/keystore.c svc/keyd/keyd_core.c svc/keyd/keyd_export.c \
           svc/vaultd/vault_store.c svc/vaultd/vaultd_core.c \
           lib/gbaudit/gbaudit.c svc/auditd/auditd_core.c svc/sentryd/sentryd_core.c svc/sentryd/sentryd_health.c svc/sentryd/sentryd_glue.c svc/canaryd/canaryd_core.c \
           svc/gbmaint/gbmaint_core.c \
           host/gbverify/gbverify.c host/gbconsole/gbconsole.c \
           host/gbcarve/gbcarve.c \
           apps/common/gbapp.c apps/malapp/malapp.c apps/flooder/flooder.c \
           apps/crasher/crasher.c apps/gbctl/gbctl.c
# libm: Unity uses isinf, which QNX keeps in libm, not libc
LDLIBS  := -lcrypto -lm
LIB_OBJ := $(LIB_SRC:%.c=$(BUILD)/%.o)
LIB     := $(BUILD)/libglovebox.a

TEST_SRC := $(wildcard tests/unit/*/test_*.c)
TEST_BIN := $(TEST_SRC:tests/unit/%.c=$(BUILD)/tests/%)
UNITY_OBJ := $(BUILD)/third_party/unity/unity.o

RESULTS ?= build/test-results

# Host tools: their logic is in LIB_SRC (tested); main.c is the command line.
TOOL_BIN := $(BUILD)/host/gbverify/gbverify $(BUILD)/host/gbcarve/gbcarve $(BUILD)/host/gbconsole/gbconsole

.PHONY: all lib tests tools test coverage fuzz seeds clean
all: lib tests tools

tools: $(TOOL_BIN)

$(BUILD)/host/gbverify/gbverify: host/gbverify/main.c $(LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/host/gbcarve/gbcarve: host/gbcarve/main.c $(LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/host/gbconsole/gbconsole: host/gbconsole/main.c $(LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

lib: $(LIB)

$(LIB): $(LIB_OBJ)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD)/%.o: %.c $(wildcard include/*.h svc/*/*.h host/*/*.h apps/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(UNITY_OBJ): third_party/unity/unity.c
	@mkdir -p $(dir $@)
	$(CC) $(UNITY_CFLAGS) -c $< -o $@

tests: $(TEST_BIN)

$(BUILD)/tests/%: tests/unit/%.c $(LIB) $(UNITY_OBJ) $(wildcard tests/unit/*.h tests/unit/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Ithird_party/unity -Wno-missing-prototypes $< $(UNITY_OBJ) $(LIB) \
	    $(LDFLAGS) $(LDLIBS) -o $@

# Each test binary writes its Unity output to build/test-results/<module>/<test>.txt;
# a failing binary fails the target after all have run.
test: tests tools
	@rm -rf $(RESULTS) && mkdir -p $(RESULTS)
	@fail=0; for t in $(TEST_BIN); do \
	    rel=$${t#$(BUILD)/tests/}; mkdir -p $(RESULTS)/$$(dirname $$rel); \
	    if "$$t" > $(RESULTS)/$$rel.txt 2>&1; then echo "PASS $$rel"; \
	    else echo "FAIL $$rel"; cat $(RESULTS)/$$rel.txt; fail=1; fi; \
	done; exit $$fail

coverage:
	rm -rf build/cov build/cov-results
	$(MAKE) -f host.mk BUILD=build/cov RESULTS=build/cov-results COVERAGE=1 SANITIZE=none test
	sh tests/coverage.sh build/cov 80

FUZZ_SRC := $(wildcard tests/fuzz/fuzz_*.c)
FUZZ_BIN := $(FUZZ_SRC:tests/fuzz/%.c=build/fuzz/%)
FUZZ_CFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -g -O1 -Iinclude -Isvc/keyd -Isvc/vaultd -Isvc/auditd -Isvc/sentryd -Isvc/canaryd -Isvc/gbmaint -Ihost/gbverify -Ihost/gbcarve -Ihost/gbconsole $(APP_INC) -fsanitize=fuzzer,address,undefined \
               -fno-sanitize-recover=all

fuzz: $(FUZZ_BIN) seeds

# One valid message per type, so fuzzing starts past the header checks.
seeds: build/fuzz/make_seeds
	@mkdir -p build/fuzz/seeds/fuzz_gbproto build/fuzz/seeds/fuzz_gbrm build/fuzz/seeds/fuzz_gbcrypto \
	    build/fuzz/seeds/fuzz_gbaudit build/fuzz/corpus/fuzz_gbproto build/fuzz/corpus/fuzz_gbrm \
	    build/fuzz/corpus/fuzz_gbcrypto build/fuzz/corpus/fuzz_gbaudit
	./build/fuzz/make_seeds build/fuzz/seeds/fuzz_gbproto build/fuzz/seeds/fuzz_gbrm \
	    build/fuzz/seeds/fuzz_gbcrypto build/fuzz/seeds/fuzz_gbaudit

build/fuzz/make_seeds: tests/fuzz/make_seeds.c $(LIB_SRC) $(wildcard include/*.h) $(wildcard tests/unit/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB_SRC) $(LDLIBS) -o $@

build/fuzz/%: tests/fuzz/%.c $(LIB_SRC) $(wildcard include/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(FUZZ_CFLAGS) $< $(LIB_SRC) $(LDLIBS) -o $@

clean:
	rm -rf build
