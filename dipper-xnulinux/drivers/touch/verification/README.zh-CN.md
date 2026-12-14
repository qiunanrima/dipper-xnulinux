# Xiaomi 8（Dipper）：ST FTS V521 初始化记录候选，4K 单对象验证

**边界**：4 种配置均只指定 drivers/input/touchscreen/fts_521/fts.o。没有链接内核、打包镜像、运行驱动、连接手机或操作固件。FTS 原驱动定义了 FW_UPDATE_ON_PROBE，补丁只是可选日志，不会阻止原自动更新路径。不得把关闭日志理解为禁止固件操作，也不能从此报告推断真机有触摸响应。

## 固定输入与方法

- LineageOS/android_kernel_xiaomi_sdm845，提交 aa8adfe9bf212c6e93238a86980b4024da4f819a，Linux 4.9.337-perf。使用固定 v14 AOA 构建配置和原 Linux host 文件；不叠加此前的 Wi-Fi、音频补丁。原参考记录文件哈希见 receipt.json 的 original_receipt，candidate-lock.json 仅保留此次核验所需的原始字段。
- Windows SHA256SUMS、原记录文件、补丁相符。对真实归档的 fts.c、fts.h、Makefile、Kconfig 逐一校验，检查补丁只向 fts.c 及 Kconfig 添加内容。开启前核实候选 fts.c 为 5d7acc3fff0d2213e215e1c39b6eac0fcef56a3b96b11ea7dcd6348eab3b0739。结束时在隔离源副本逆向应用并复核四项原始校验值。
- 固定 Clang/LLD 19.1.7、LLVM IAS、GCC 7.5 辅助工具、bc 1.07.1，10 个工具逐项检查摘要和版本。所有实际命令均为 --target=aarch64-linux-gnu、-g0、-Werror，未用 -Wno-error。没有提取、引入或打包 FTS 的 fts_fw.h 及 fts_limits.h。
- 4 个互相隔离的 O=，原始、补丁默认关、手动启用、从启用再关闭。各组均执行 olddefconfig；原始配置严格匹配，补丁后仅新增 CONFIG_TOUCHSCREEN_ST_FTS_V521_INIT_LOG 一项，默认关与回关的配置逐字节相同。分别用每组生成的 auto.conf 与 3 层原厂 Makefile 求值检查 touchscreen/ → fts_521/ → fts.o 被 obj-y 各选中一次。并未链接此目录整棵子树。

## 对象和静态审计

- 原版、默认关、回关的 fts.o 三者逐字节相同，120,912 B，SHA-256 802a75bb72cd0a3549b343dcf87e5082791b40e2661f7340b868aeff11a8398f。无 fts-init-v1 记录字符串。
- 开启后 123,096 B，增加 2,184 B，SHA-256 a15a649ab73af2a8da46d70b66db923ada29822877b06a583c7e5bb35c9193a0。15 种初始化记录标签均可核对到 .text 中指向它们的 ADRP + ADD 地址重定位对。chip_init 和 sense_return 各有两组引用，三个 IRQ 结果分支共用一处最终日志调用；不能把地址引用、调用点数量理解为真机事件数量。
- 四组全局定义名集合一致；开启后外部未定义名从 154 到 155，只新增 _dev_info，定义可见本版 drivers/base/core.c。开启后的外部静态分支数量变化仅为 _dev_info 0→15、printk 233→235；不据此推断动态执行次数。input_register_device、request_threaded_irq、drm_register_client、fts_crc_check、fts_enableInterrupt、flashProcedure 的静态分支位置数各自保持不变。只说明原有路径仍存在，不证明时序或硬件行为。
- 证据包不含内核、驱动二进制、原始 .cmd、日志或机器路径。原命令摘要受编译目录影响，不要求换目录后字节相同。原始对象和 .cmd 仅在本机私有复核目录保留。

## 本地离线复核

验证 SHA256SUMS 后在空的非 Git 工作目录执行；传入既有固定输入的绝对路径。HELPER_ZIP 为既有 Mi8-WiFi-v14-QCOM-closure-source.zip，只取校验工具和工具清单，不应用无线补丁。K14_HELPERS 仅需该固定包的 check49.py、audit49.py 和 toolchain.json。

```sh
python3 -IB "$EVIDENCE/fts_objects.py" --wifi "$HELPER_ZIP" --source "$VENDOR_TAR" --trim "$V14_TRIM_ZIP" --host "$PINNED_HOST14" --tools "$CLANG19_ROOT" --bc "$BC"
python3 -IB "$EVIDENCE/audit_fts.py" --receipt "$PWD/fts-receipt" --k14 "$K14_HELPERS" --tools "$CLANG19_ROOT"
```

