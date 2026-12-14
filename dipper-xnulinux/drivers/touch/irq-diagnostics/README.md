# 小米 8：只读触控与按键 IRQ 窗口

用途：在已确认的小米 8 Linux 4.9 测试界面，区分“输入设备已经注册”和“指定中断在受控动作窗口中有增长”。这**不能**证明触控坐标、按键映射、应用输入或 XNU 转发已经可用。

## 运行范围

- 默认 `list` 只列出四个固定 IRQ 名是否可见、唯一，不读计数。不显示其他 IRQ 名、IRQ 编号、每核数值或标识符。
- `touch`、`volume-up`、`volume-down` 每次只测一条线。只在用户正参与的专用测试界面运行。电源键只做注册检查，不能作为动作参数。不要在解锁、输入密码或正常私人使用时采样。
- 原样以 LF 和 ASCII 送到现有测试 shell 的标准输入，解释器为 `/bin/ash -s -- list`。先检查目标为 `unique`。需要动作验证时，在同一解释器调用中把 `list` 换成一个测试目标。实时看标准输出，不要等程序退出再显示。无需写入手机文件、挂载 procfs、访问 evdev、改变权限、注入事件、加载固件或重启。
- 开始时手离屏和按键。看到 `stage=single-test` 后，在 5 秒内轻触一次或短按一次指定音量键；不要长按。若不能同步观察提示，不做动作判定。为减少偶发后台 IRQ 的影响，可对相同目标先静置完整一轮作对照，再测一次受控动作。测试为单次运行，不会循环监听。
- 基线 2 秒、动作期 5 秒，另有 sysfs 遍历时间；只比较三个离散采样点。计数格式限定为这个内核的 8 个 possible CPU 的十进制 uint32。检测到共享、重复、绑定变化、格式异常、基线活动、计数回退或权限不足都不能作肯定推断。两个采样之间若发生未被观察到的硬件变更，也无法排除。
- 退出 0：`metadata-only` 只表示完成枚举，逐项看可见性；`irq-advanced` 仅表示稳定基线后的目标 IRQ 增长。退出 1：`no-irq-change`，没有观测到增长，不能单独判硬件故障。退出 2：不可判定；64：参数无效。不要为此放宽权限。

## 固定版依据

- [4.9 的 actions 和 per_cpu_count](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/kernel/irq/irqdesc.c#L119-L282) 都来自 `/sys/kernel/irq/<n>/`；动作名与每核计数均逗号分隔。共享中断不能用于归因。
- [FTS 驱动名](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/input/touchscreen/fts_521/fts.h#L44) 与 [IRQ 注册](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/input/touchscreen/fts_521/fts.c#L3409-L3410) 为 `fts`。实机上已知 I²C 3-0049 绑定 FTS，但绑定与 IRQ 工作是两级证据。
- [GPIO 按键](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/input/keyboard/gpio_keys.c#L540-L544) 使用设备树 label；12 个 Dipper DT 的音量上均为 `volume_up`。音量下和电源来自 [PMIC PON](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/input/misc/qpnp-power-on.c#L1292-L1326) 的 `qpnp_resin_status` 和 `qpnp_kpdpwr_status`。不把 bark 处理器、相似名称、Goodix 或霍尔开关混入。

## 可复现的离线验证

从项目根目录运行：

```sh
sh -n tools/dipper-input-irq/irq-window.sh
python -B tools/dipper-input-irq/test_irq_window.py
```

Windows 可用 Git 自带的 sh，Linux 可用 dash；也可设置 `DIPPER_TEST_SH` 为 sh 或 busybox 可执行文件。测试仅在临时目录合成文件树，不读主机 IRQ。覆盖独立按键、名称误匹配、共享与迁移、无权限或缺失、计数回绕、非法数据、计时器失败等情况，并核对没有改动 fixture 或输出原始数值。

可选 ARM64 二次验证，仅在 Linux 构建机执行；需要现有项目的通用 4K Linux 4.9 Image、匹配的 Debian arm64 busybox-static 包、解包的 amd64 QEMU 工具目录及 dpkg-deb。脚本校验内核和 BusyBox 摘要，只构造临时内存根盘；不使用手机镜像、网络、磁盘透传或主机输入。

```sh
python3 -B tools/dipper-input-irq/test_irq_qemu.py \
  --image "$GENERIC_ARM64_49_IMAGE" \
  --busybox-deb "$BUSYBOX_STATIC_ARM64_DEB" \
  --qemu-root "$QEMU_ROOT"
```

本轮结果：Windows Git sh 及 Linux sh 均通过 12 组单元测试；QEMU 10.0.13 / ARM64 Linux 4.9 / BusyBox ash 的 27 个合成场景逐项匹配主机退出码和完整输出，另通过 1 次真实 2+5 秒计时、合成静止计数测试。BusyBox 的 SHA-256 与 v14、v17 的 `/bin/busybox` 相同。单核虚拟机读取的是合成的 8 核计数，不是手机中断。未在实机运行本工具。

## 与存储、USB 验收分开

[Venus L2 实机矩阵](../../docs/dipper-io-acceptance-20261212/README.md)：ADB 有实际数据交互，DWC3 处于 configured / high-speed；仅证明 USB 设备端，不证明主机模式或充电协议。UFS 的 host0 为 ufshcd，6 个 LUN 报告 running 和非零容量；仅是 sysfs 枚举，未打开块设备、读取分区、挂载或写盘。
