# SPDX-License-Identifier: GPL-2.0-only
ifneq ($(KERNELRELEASE),)
obj-m := xnl49_host_probe.o
else
ARCH ?= arm64
CROSS_COMPILE ?= aarch64-linux-gnu-
.PHONY: all clean
all:
	@test -n "$(KDIR)" || { echo 'Set KDIR to the prepared ARM64 Linux 4.9 kernel build tree'; exit 2; }
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH="$(ARCH)" CROSS_COMPILE="$(CROSS_COMPILE)" modules
clean:
	@test -n "$(KDIR)" || exit 2
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH="$(ARCH)" CROSS_COMPILE="$(CROSS_COMPILE)" clean
endif
