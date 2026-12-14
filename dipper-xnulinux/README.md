# dipper-xnulinux

Xiaomi Mi 8 (dipper), Linux 4.9 arm64 host and XNU integration experiments. This branch is a source-only checkpoint, not a complete build tree or a bootable distribution. It does not change the existing compiler CI.

- `drivers/`: default-off observation patches for touch, audio, and Wi-Fi. Compile evidence is not device acceptance.
- `fki/storage-d49/`: experimental Linux host storage code and host test sources. No registered guest interface or accepted full FKI implementation.
- `xnu/`: scripts and pinned inputs for experiments based on Apple's published Firehose and clock sources. Third-party source trees and SDKs are not bundled.
- `linux/`: isolated Linux 4.9 source probes for early firmware file reading and host resource ownership, not a board image.

Linux board baseline: [LineageOS SDM845, aa8adfe9](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/tree/aa8adfe9bf212c6e93238a86980b4024da4f819a). XNU references use Apple's [open-source XNU](https://github.com/apple-oss-distributions/xnu); FKI reference: [AFK-surf/xnulinux, 86cd8e53](https://github.com/AFK-surf/xnulinux/tree/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5). Follow each upstream license and the source-file notices.

This checkpoint does not assert a real Dipper XNU boot, full driver enablement, or usable iOS/macOS userspace. Firmware, compiled artifacts, internal logs, and credentials are excluded.
