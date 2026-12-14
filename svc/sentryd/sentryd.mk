# sentryd.mk - QNX build of sentryd (M8, M9): the core, its host-tested
# glue and the QNX side in sentryd_main.c. Needs QNX SDP 8.0: source
# qnxsdp-env.sh first so qcc is on PATH.
#
#   make -f svc/sentryd/sentryd.mk [ARCH=x86_64|aarch64le]
#
# Run from the top of the repository. The binary goes to
# build/qnx-<ARCH>/bin/sentryd. Links libsecpol and libsecpolev; the image
# must carry libsecpolev.so.1 (spike S2). qcc already adds
# -fstack-protector-strong, PIE and full RELRO; _FORTIFY_SOURCE needs an
# optimisation level, hence -O2.
#
# SPDX-License-Identifier: Apache-2.0

ARCH  ?= x86_64
QCC   ?= qcc
BUILD ?= build/qnx-$(ARCH)

ifeq ($(filter $(ARCH),x86_64 aarch64le),)
$(error ARCH must be x86_64 or aarch64le)
endif

WARN := -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wshadow -Wstrict-prototypes \
        -Wmissing-prototypes -Wcast-qual -Wvla -Werror

# -std=c11 turns off qcc's implicit _QNX_SOURCE, which the resource manager,
# procmgr and libsecpol headers need, so it is set here.
CFLAGS := -Vgcc_nto$(ARCH) -std=c11 -D_QNX_SOURCE -O2 -g $(WARN) -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE \
          -Iinclude -Isvc/sentryd -Isvc/common -Iapps/common
ifeq ($(ARCH),aarch64le)
CFLAGS += -mbranch-protection=pac-ret+leaf
endif
LDFLAGS := -Vgcc_nto$(ARCH) -Wl,-z,defs -pie -Wl,-z,relro,-z,now

# The wire codec and command table, the client call sentryd makes to auditd
# and vaultd (gbapp_call, host-tested in UT-M11-01), the core and the glue.
SRC := svc/sentryd/sentryd_main.c svc/sentryd/sentryd_glue.c svc/sentryd/sentryd_core.c \
       svc/sentryd/sentryd_health.c lib/gbproto/gbproto.c lib/gbproto/gbproto_check.c \
       lib/gbrm/gbrm_acl.c lib/gbsvc/gbsvc.c svc/common/gbsvc_qnx.c apps/common/gbapp.c
OBJ  := $(SRC:%.c=$(BUILD)/%.o)
LIBS := -lsecpolev -lsecpol -lcrypto
HDR  := $(wildcard include/*.h svc/sentryd/*.h svc/common/*.h apps/common/*.h)

.PHONY: all clean
all: $(BUILD)/bin/sentryd

$(BUILD)/%.o: %.c $(HDR)
	@mkdir -p $(dir $@)
	$(QCC) $(CFLAGS) -c $< -o $@

$(BUILD)/bin/sentryd: $(OBJ)
	@mkdir -p $(dir $@)
	$(QCC) $(LDFLAGS) $^ $(LIBS) -o $@

clean:
	rm -f $(BUILD)/bin/sentryd $(OBJ)
