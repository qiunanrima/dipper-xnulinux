// SPDX-License-Identifier: GPL-2.0-only
/* Linux-only, single-boot synthetic read. Does not define or call FKI. */
#include <linux/device.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/firmware.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/of.h>
#include <linux/string.h>

#if !defined(CONFIG_ARM64_4K_PAGES) || !defined(CONFIG_FW_LOADER) || \
    !defined(CONFIG_BLK_DEV_INITRD) || defined(CONFIG_FW_LOADER_USER_HELPER) || \
    defined(CONFIG_FW_LOADER_USER_HELPER_FALLBACK) || defined(MODULE)
#error R82 is the unmodified helper-off built-in virt control only
#endif

static int __init r82_ascii_init(void)
{
	static const char expected[] = "Mi8 R82 public ASCII sample\n";
	struct device *dev;
	const struct firmware *hit = NULL, *miss = NULL;
	unsigned long len = 0;
	int found, missing, same = 0, puts = 0, null_miss;

	if (!of_machine_is_compatible("linux,dummy-virt"))
		return -ENODEV;
	dev = root_device_register("mi8-r82-readonly");
	if (IS_ERR(dev)) {
		pr_err("R82 registration failed\n");
		return PTR_ERR(dev);
	}
	pr_info("R82 begin direct-only helper=compiled-out\n");
	found = request_firmware_direct(&hit, "mi8-r82-demo.txt", dev);
	if (found == 0 && hit) {
		len = hit->size;
		same = hit->data && len == sizeof(expected) - 1 &&
		       !memcmp(hit->data, expected, len);
		release_firmware(hit);
		hit = NULL;
		++puts;
	}
	missing = request_firmware_direct(&miss, "mi8-r82-absent.txt", dev);
	null_miss = !miss;
	if (missing == 0 && miss) {
		release_firmware(miss);
		miss = NULL;
		++puts;
	}
	root_device_unregister(dev);
	pr_info("R82 hit=%d bytes=%lu equal=%d release_returns=%d miss=%d null=%d\n",
		found, len, same, puts, missing, null_miss);
	if (found || !same || puts != 1 || missing != -ENOENT || !null_miss)
		return -EINVAL;
	return 0;
}
device_initcall(r82_ascii_init);
