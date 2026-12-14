# gbmaint.mk - QNX build of gbmaint, the boot-time erase step (SR-33): the
# core (host-tested in UT-SR33-01), the keystore codec it shares with keyd,
# libgbsvc for the identity file and the step note, and the QNX side in
# gbmaint_main.c. Needs QNX SDP 8.0: source qnxsdp-env.sh first so qcc is
# on PATH.
#
#   make -f svc/gbmaint/gbmaint.mk [ARCH=x86_64|aarch64le]
#
# Run from the top of the repository. The binary goes to
# build/qnx-<ARCH>/bin/gbmaint. qcc already adds -fstack-protector-strong,
# PIE and full RELRO; _FORTIFY_SOURCE needs an optimisation level, hence -O2.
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

CFLAGS := -Vgcc_nto$(ARCH) -std=c11 -D_QNX_SOURCE -O2 -g $(WARN) -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE \
          -Iinclude -Isvc/gbmaint -Isvc/keyd
ifeq ($(ARCH),aarch64le)
CFLAGS += -mbranch-protection=pac-ret+leaf
endif
LDFLAGS := -Vgcc_nto$(ARCH) -Wl,-z,defs -pie -Wl,-z,relro,-z,now

# libgbsvc needs the wire codec and command table; the keystore codec needs
# libgbcrypto (the new device secret comes from gbc_random).
SRC := svc/gbmaint/gbmaint_main.c svc/gbmaint/gbmaint_core.c svc/keyd/keystore.c \
       lib/gbcrypto/gbcrypto.c lib/gbsvc/gbsvc.c lib/gbproto/gbproto.c lib/gbproto/gbproto_check.c \
       lib/gbrm/gbrm_acl.c
OBJ  := $(SRC:%.c=$(BUILD)/%.o)
LIBS := -lcrypto
HDR  := $(wildcard include/*.h svc/gbmaint/*.h svc/keyd/*.h)

.PHONY: all clean
all: $(BUILD)/bin/gbmaint

$(BUILD)/%.o: %.c $(HDR)
	@mkdir -p $(dir $@)
	$(QCC) $(CFLAGS) -c $< -o $@

$(BUILD)/bin/gbmaint: $(OBJ)
	@mkdir -p $(dir $@)
	$(QCC) $(LDFLAGS) $^ $(LIBS) -o $@

clean:
	rm -f $(BUILD)/bin/gbmaint $(OBJ)
