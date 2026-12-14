# apps.mk - QNX build of the demo and attack apps (M11): navapp, phonesync,
# malapp, flooder, crasher, tracegrab and the gbctl login and handover CLI.
# Needs QNX SDP 8.0: source qnxsdp-env.sh first so qcc is on PATH.
#
#   make -f apps/apps.mk [ARCH=x86_64|aarch64le]
#
# Run from the top of the repository. Binaries go to build/qnx-<ARCH>/bin/.
# The app logic is in host-tested files (tests/unit/apps, UT-M11-01); this
# file adds what only QNX has: each app's main.c and the devctl transport in
# apps/common/gbapp_qnx.c. qcc already adds -fstack-protector-strong, PIE and
# full RELRO; _FORTIFY_SOURCE needs an optimisation level, hence -O2.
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

# -std=c11 turns off qcc's implicit _QNX_SOURCE, which <devctl.h>,
# <sys/dispatch.h>, <sys/resmgr.h> and TraceEvent() need, so it is set here.
CFLAGS := -Vgcc_nto$(ARCH) -std=c11 -D_QNX_SOURCE -O2 -g $(WARN) -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE \
          -Iinclude -Iapps/common -Iapps/malapp -Iapps/flooder -Iapps/crasher -Iapps/gbctl
ifeq ($(ARCH),aarch64le)
CFLAGS += -mbranch-protection=pac-ret+leaf
endif
LDFLAGS := -Vgcc_nto$(ARCH) -Wl,-z,defs -pie -Wl,-z,relro,-z,now

# The vault and keyd client: wire codec, command table, request and reply
# handling, and the devctl transport.
CLIENT := lib/gbproto/gbproto.c lib/gbproto/gbproto_check.c lib/gbrm/gbrm_acl.c \
          apps/common/gbapp.c apps/common/gbapp_qnx.c
# The OpenSSL wrapper: gbctl's recovery codes and malapp's random key.
CRYPTO := lib/gbcrypto/gbcrypto.c

APPS := navapp phonesync malapp flooder crasher tracegrab gbctl spoofprobe
BIN  := $(APPS:%=$(BUILD)/bin/%)

# Each app's files besides its main.c, and its libraries. crasher uses the
# client only for the marker check it shares with navapp and phonesync;
# tracegrab uses only the bounded child wait in gbapp_qnx.c.
navapp_SRC    := $(CLIENT)
phonesync_SRC := $(CLIENT)
malapp_SRC    := apps/malapp/malapp.c $(CLIENT) $(CRYPTO)
malapp_LIBS   := -lcrypto
flooder_SRC   := apps/flooder/flooder.c
crasher_SRC   := apps/crasher/crasher.c $(CLIENT)
tracegrab_SRC := apps/common/gbapp_qnx.c
gbctl_SRC     := apps/gbctl/gbctl.c $(CLIENT) $(CRYPTO)
gbctl_LIBS    := -lcrypto
# spoofprobe (test image only): forged/impersonating client, uses the same
# client path as the real apps so the servers are what refuse each message.
spoofprobe_SRC := $(CLIENT)

HDR := $(wildcard include/*.h apps/*/*.h)

.PHONY: all clean
all: $(BIN)

$(BUILD)/%.o: %.c $(HDR)
	@mkdir -p $(dir $@)
	$(QCC) $(CFLAGS) -c $< -o $@

# One link rule per app: its main.c, its other files, its libraries.
define app_rule
$(BUILD)/bin/$(1): $(BUILD)/apps/$(1)/main.o $(addprefix $(BUILD)/,$($(1)_SRC:.c=.o))
	@mkdir -p $$(dir $$@)
	$(QCC) $(LDFLAGS) $$^ $($(1)_LIBS) -o $$@
endef
$(foreach a,$(APPS),$(eval $(call app_rule,$(a))))

clean:
	rm -rf $(BUILD)
