# 小米 8 Dipper：ADSP/Tavil 被动观察补丁的四组对象验证

范围：厂商 ARM64 Linux 4.9.337-perf，4 KiB 页面，LineageOS/android_kernel_xiaomi_sdm845 @ aa8adfe9bf212c6e93238a86980b4024da4f819a。只验证指定的内建音频对象，不是整核链接、可启动镜像、声卡注册、扬声器出声或 XNU 进展。未启动或操作手机。

## 实测

1. 固定源码、v14 配置封存件和 host 输入复用前次 SDM845 基线。Windows 端确认参考包 SHA-256 为 4df8bf2410b0659d39be8a3f9128f2ed03826c3c730d47ee1f0d2d3300f80457，包内 13 个摘要、外部补丁与包内补丁一致。只转入补丁和 2 份源码锁。先在固定完整源码归档中核验 24 + 13 个文件，再在独立源副本中复验；不是拿参考片段替换源码。
2. 原版 4、补丁默认关 4、补丁开 5、从开启配置回关 4，共 17 个 AArch64 ELF64 LE ET_REL 对象，分开 O=，逐组 olddefconfig。原版的 sdm845.o 与上次独立基线逐字节相同。原版 → 默认关 → 回关三者的四个同名对象全部逐字节相同，无需排除行号等元数据。默认关和回关配置逐字节相同；相比原始配置只增加一个未启用项。启用仅改变 CONFIG_XNL49_DIPPER_AUDIO_WATCH。
3. 所有对象均继承真实 techpack/audio/Makefile、sdm845auto.conf、强制头和两处包含路径。三个目录仅在暂存树内使用同一套 Kbuild 继承规则。采集的 obj-y 来自真实叶目标 Makefile 求值，不是从手动点名的对象倒推。DSP 四组中 mi8_audio_watch.o 的入选次数为 0、0、1、0；未链接 DSP 子树。17 项实际编译命令均为 Clang ARM64、-g0、-Werror，未使用 -Wno-error 降级；工具链清单、对象和原始命令文件摘要在 receipt.json。命令摘要受本地目录影响，不要求跨目录复现。
4. 开启后，audio_notifier、audio_pdr、apr、sdm845 分别有 7、1、4、6 处指向 mi8a_record 的 AArch64 CALL26/JUMP26 重定位。它们是静态指令位置，不是运行计数。4 个原对象唯一新增的未定义名称由观察对象中唯一的全局定义覆盖，不是内核导出。按整组未定义名称并集扣除组内全局定义，外部名称数从 138 到 141，多 kernel_kobj、scnprintf 和 sysfs_create_file_ns。在原源码内也能分别查到三者的定义和导出；名称覆盖不等于实际链接。
5. Tavil 匹配串及 devm_snd_soc_register_card、snd_soc_unregister_card 两项在所有组内保留。原校验器把“保留”误按“仅一处注册指令”检查，开启版被它拒绝，因此复核了反汇编与控制流：原版及两个关闭组各 1 个注册静态调用点，开启组 .text 的 0x6b0 和 0x6d0 两个注册位置位于互斥分支。脚本对这份固定构建的 probe 函数按 AArch64 直接分支遍历，两条路径都能到达返回点，单条路径至多经过一个调用点。该检查按函数调用后正常返回建模，忽略 __stack_chk_fail 之后的路径；不证明实机只执行一次 probe，也不排除重试。没有更改候选代码。观察属性 mi8a1 在生成对象中为 0400，show 指向 mi8a_show，store 为零且没有 store 重定位。未验证 sysfs 挂载、事件产生、音频服务、功放或硬件状态。

## 在同一组固定的本地输入上复核

此公开版只保留源码与输入锁，以下实测数字来自原始验证，不含本机构建回执。补丁位于上级目录。先从本目录创建独立副本，再在空的、非 Git 工作目录运行；请用现有离线输入的绝对路径设置环境变量，不要用当前开发树作为输出目录。

```sh
EVIDENCE=$(mktemp -d)
cp watch_objects.py audit_watch.py api-lock.json source-lock.json ../mi8-audio-watch.patch "$EVIDENCE/"
cd "$(mktemp -d)"
python3 -IB "$EVIDENCE/watch_objects.py" --wifi "$HELPER_ZIP" --source "$VENDOR_TAR" --trim "$V14_TRIM_ZIP" --host "$PINNED_HOST14" --tools "$CLANG19_ROOT" --bc "$BC"
python3 -IB "$EVIDENCE/audit_watch.py" --receipt "$PWD/watch-receipt" --k14 "$K14_HELPERS" --tools "$CLANG19_ROOT"
```

HELPER_ZIP 是上一轮已固定的 Mi8-WiFi-v14-QCOM-closure-source.zip，仅复用工具清单和本地校验工具，不应用无线补丁。K14_HELPERS 仅需该原包的 check49.py、audit49.py 和 toolchain.json；摘要由脚本校验。构建脚本只解包所需文件，默认保留本地产物以便复核。不要转发本地 watch-receipt 的原始 .cmd 或二进制。

