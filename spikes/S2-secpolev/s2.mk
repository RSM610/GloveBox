# s2.mk - build the spike S2 programs for QNX 8.0 with qcc.
#
#   source ~/qnx800/qnxsdp-env.sh
#   make -f s2.mk                # x86_64, the QEMU image
#   make -f s2.mk STD=gnu11      # if a QNX header refuses strict C11
#   make -f s2.mk WERROR=0       # to see a warning instead of stopping on it
#
# SPDX-License-Identifier: Apache-2.0

T      ?= x86_64
STD    ?= c11
WERROR ?= 1
CC     := qcc -Vgcc_nto$(T)
BUILD  := build/$(T)

CFLAGS := -std=$(STD) -D_QNX_SOURCE -O2 -g -Wall -Wextra -Wformat=2 -Wshadow \
          -Wstrict-prototypes -fstack-protector-strong
ifeq ($(WERROR),1)
CFLAGS += -Werror
endif

all: $(BUILD)/s2reader $(BUILD)/s2probe

$(BUILD)/s2reader: s2reader.c s2common.c s2common.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ s2reader.c s2common.c -lsecpolev

$(BUILD)/s2probe: s2probe.c s2common.c s2common.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ s2probe.c s2common.c -lsecpol

clean:
	rm -rf build

.PHONY: all clean
