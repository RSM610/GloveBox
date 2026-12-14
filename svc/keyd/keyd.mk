# keyd.mk - QNX build of keyd (M4): the core and keystore, the shared serve
# path and report queue (libgbsvc, host-tested in UT-M3-03) and the QNX side
# in keyd_main.c. Needs QNX SDP 8.0: source qnxsdp-env.sh first so qcc is on
# PATH.
#
#   make -f svc/keyd/keyd.mk [ARCH=x86_64|aarch64le] [DEBUG_EXPORT=1]
#
# DEBUG_EXPORT=1 is for scenario S2 test images only: it adds keyd -X, which
# writes the device secret and wrappers to a file (keyd_export.h). It builds
# into build/qnx-<ARCH>-debug-export so a release build never picks up its
# objects. A release keyd must show 0 for
#   strings build/qnx-<ARCH>/bin/keyd | grep -c KEYD-DEBUG-EXPORT
#
# Run from the top of the repository. The binary goes to
# build/qnx-<ARCH>/bin/keyd. Links libsecpol. qcc already adds
# -fstack-protector-strong, PIE and full RELRO; _FORTIFY_SOURCE needs an
# optimisation level, hence -O2.
#
# SPDX-License-Identifier: Apache-2.0

ARCH  ?= x86_64
QCC   ?= qcc
DEBUG_EXPORT ?= 0
BUILD ?= build/qnx-$(ARCH)$(if $(filter 1,$(DEBUG_EXPORT)),-debug-export)

ifeq ($(filter $(ARCH),x86_64 aarch64le),)
$(error ARCH must be x86_64 or aarch64le)
endif

WARN := -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wshadow -Wstrict-prototypes \
        -Wmissing-prototypes -Wcast-qual -Wvla -Werror

# -std=c11 turns off qcc's implicit _QNX_SOURCE, which the resource manager,
# procmgr and libsecpol headers need, so it is set here.
CFLAGS := -Vgcc_nto$(ARCH) -std=c11 -D_QNX_SOURCE -O2 -g $(WARN) -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE \
          -Iinclude -Isvc/keyd -Isvc/common -Iapps/common
ifeq ($(ARCH),aarch64le)
CFLAGS += -mbranch-protection=pac-ret+leaf
endif
LDFLAGS := -Vgcc_nto$(ARCH) -Wl,-z,defs -pie -Wl,-z,relro,-z,now

# The wire codec and command table, libgbsvc and its QNX half, the client
# call (gbapp_call, UT-M11-01), the keystore and the core.
SRC := svc/keyd/keyd_main.c svc/keyd/keyd_core.c svc/keyd/keystore.c \
       lib/gbcrypto/gbcrypto.c svc/common/gbsvc_qnx.c lib/gbproto/gbproto.c lib/gbproto/gbproto_check.c \
       lib/gbrm/gbrm_acl.c lib/gbsvc/gbsvc.c apps/common/gbapp.c
ifeq ($(DEBUG_EXPORT),1)
CFLAGS += -DGB_DEBUG_EXPORT
SRC    += svc/keyd/keyd_export.c
endif
OBJ  := $(SRC:%.c=$(BUILD)/%.o)
LIBS := -lsecpol -lcrypto
HDR  := $(wildcard include/*.h svc/keyd/*.h svc/common/*.h apps/common/*.h)

.PHONY: all clean
all: $(BUILD)/bin/keyd

$(BUILD)/%.o: %.c $(HDR)
	@mkdir -p $(dir $@)
	$(QCC) $(CFLAGS) -c $< -o $@

$(BUILD)/bin/keyd: $(OBJ)
	@mkdir -p $(dir $@)
	$(QCC) $(LDFLAGS) $^ $(LIBS) -o $@

clean:
	rm -f $(BUILD)/bin/keyd $(OBJ)
