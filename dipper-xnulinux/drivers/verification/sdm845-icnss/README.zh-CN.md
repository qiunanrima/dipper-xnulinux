# 小米 8 Dipper 4.9.337-perf｜音频和 Wi-Fi 单对象回执

**只验证 ARM64 Linux Kbuild 单对象。未整核链接、打包、开机、检测或使用硬件；不代表音频出声、Wi-Fi 联网或 XNU 启动。** 使用未修改的音频基线脚本和 ICNSS 观测补丁，未改共享树。此公开版保留源脚本与说明，补丁位于两级上方的 wifi 目录，不含驱动二进制、原始编译命令、固件或设备日志。

## 输入与结果

- 参考源：LineageOS/android_kernel_xiaomi_sdm845，提交 aa8adfe9bf212c6e93238a86980b4024da4f819a。基线配置与已验 v14/AOA 精确相同，ARM64 4 KiB、VA39。Clang/LLD 19.1.7、GCC 7.5 helpers、bc 1.07.1。两种目标均核查编译命令 -Werror、--target=aarch64-linux-gnu 和 -g0；未添加 -Wno-error。
- 音频：仅 techpack/audio/asoc/sdm845.o。独立副本使用临时 Kbuild 串接原音频父/子 Makefile，保持 SDM845 自动配置、强制头和 include。对象 195704 B，ELF64 LE AArch64 ET_REL，SHA256 50d978ae2363b5a3ec5799da9cc0f4be4d960412fe01579d52efd5c29acbc7c4。可见 Tavil 匹配串，devm_snd_soc_register_card 和 snd_soc_unregister_card 均有一次 CALL26，95 个外部名称留待正式链接。没有编入另一个音频观测候选，无法复原历史 v3 或证明已注册、已播放。
- Wi-Fi：仅 drivers/soc/qcom/icnss.o，先应用原 0001 MPSS 补丁，MPSS 观察始终禁用。基线对象 182136 B，SHA256 a8f3eeed22312d0e8b52bc83bb733249435da41444cd81e4bff1ada35b17db74，与上次 QCOM 子树回关所得 icnss.o 逐字节相同。随后叠加本包 0002。默认关和回关均 182136 B、SHA256 0f6fe2820dbf55b9f170b62fe8a0a24c4160f1d154e081a2d015de6d627d6c18，可执行节、外部引用与基线一致，整对象仅 3 个 __bug_table 行号从 603 变成 604，对应同一 WARN_ON(r < 0)。开启 XNL49_DIPPER_WLFW_WATCH 后，187664 B、SHA256 fe642232d23c73fc2db509a63b5875b513bfbc3a9b5db70d251ec05c4d98f48f。对象中的 mi8w2 属性是 0400，show 指向 mi8w2_show，store 为 NULL 且无重定位。开启时多出 3 个外部名称：driver_create_file、driver_remove_file、scnprintf。四组外部可见定义相同；每组单独新建 O=。包含 Werror/开关/且仅有单个 QCOM 目标/obj-y 成员核查，并未重编整个 QCOM 子树。
- 开启后锁调用点数量和 kfree 静态重定位数变化见本地复核运行生成的 repeat.json。对象的静态调用点数不等于某一路径的运行次数；不能据此判定行为或时序等价。后续应由驱动负责人核对同一配置下的实际注册、通知、事件和卸载证据。
- 两个原始 receipt 内的 command 哈希是对应构建目录下的 .cmd 摘要，会随临时路径变化，不能要求换目录重跑仍相同。复核以配置、源工具校验、目标类型、符号、节和对象摘要为准。

## 离线复核

需要固定 Linux x86_64 本地输入：WIFI 是 Mi8-WiFi-v14-QCOM-closure-source.zip（SHA256 98c3255acf072e94a79ca361e42e1ae69ee4208bca2608efd6c2ea5e0ebca24b）；K14 是此包校验后解出的目录，含原 check49.py、audit49.py 和 toolchain.json。SOURCE 是同提交 tar.gz（fe138f99…）；TRIM 是 lineage-4.9.337-dipper-aoa-trim-source.zip（da0cb8f2…），HOST 是其中配套的原 Linux-only host/ 四文件目录，TOOLS 和 BC 为对应固定工具目录和单独 bc 路径。完整输入哈希及布局参见原 Wi-Fi 包。禁止把输出指向源码、工具或已有仓库；使用含足够空间的新建纯 ASCII 非仓库目录。以下用 Bash，变量都是已校验的本地绝对路径，S 为该 README 所在目录。

```bash
set -eu
umask 077
cd "$S"
common=(--wifi "$WIFI" --source "$SOURCE" --trim "$TRIM" --host "$HOST" --tools "$TOOLS" --bc "$BC")
D=$(mktemp -d /tmp/mi8-crosscheck.XXXXXXXX)
mkdir "$D/a" "$D/w"
(cd "$D/a"; python3 -IB "$S/sdm845_baseline.py" "${common[@]}")
(cd "$D/w"; python3 -IB "$S/icnss_object.py" "${common[@]}" --patch "$S/../../wifi/0002-dipper-icnss-wlfw-observer.patch")
python3 -IB "$S/audit_objects.py" --k14 "$K14" --audio "$D/a/sdm845-receipt" --wifi "$D/w/icnss-receipt" --tools "$TOOLS" > "$D/repeat.json"
cat "$D/repeat.json"
```

上述仅复核本地可信、版本固定的构建输出。临时目录中的 .o 和 .cmd 留作本机复核，不要向外发布。内核补丁与源脚本适用 GPL-2.0-only；原厂商源码和依赖不在本交付内。

