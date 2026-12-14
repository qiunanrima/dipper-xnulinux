# 小米 8（dipper）· C33D Linux 4.9 内建诊断

**已验：原板配置的 ARM64 整核链接和静态检查。未验：真机启动、USB 枚举、ADB、返回 Android、XNU。** 这是私有增量源码和复核记录，不是 boot.img，不含可刷写文件、用户媒体、固件、原始日志、账户信息或密码。虚拟平台的镜像也不能替代板级镜像。

## 构建结果

LineageOS android_kernel_xiaomi_sdm845，提交 `aa8adfe9bf212c6e93238a86980b4024da4f819a`；`vendor/xiaomi/mi845_defconfig` + `vendor/xiaomi/dipper.config`。Linux 4.9.337-perf，4 KiB，VA39，NR_CPUS=8，HZ=100。V1 诊断只使用逻辑 CPU0，不改变 Linux 的处理器数量。四阶段使用同一工具链和输出树，先构建原版，再增量链接三个状态。

| 阶段 | Image.gz-dtb 字节 | SHA-256 前 16 位 | 宿主/诊断全局符号 |
| --- | ---: | --- | ---: |
| 无改动板级原版 | 25,560,097 | a55cd565fd8e593d | 0 |
| 已接入，默认关 | 25,560,064 | 9a4bd7b786be2085 | 0 |
| 显式开启 | 25,564,150 | 28bf50f6e973dc88 | 29 |
| 重新关闭 | 25,560,064 | 9a4bd7b786be2085 | 0 |

开启较默认关闭增加 4,086 字节。再次关闭后的 Image、Image.gz、Image.gz-dtb、vmlinux、System.map 均与第一次默认关闭的摘要相符。原版和默认关的全符号名称多重集相同，但内嵌配置多了未启用项，原版和默认关的二进制并不相同。再次关闭后单个旧目标文件可能留在增量构建目录；以最终链接及 Image 为准。每阶段都反解头部、压缩内容、IKCONFIG、追加 DTB、最终 ELF 与符号表，详见 `result.json`。该原版是未裁剪的 Lineage 板级基线，不是此前曾在设备上测试的 Android-only-slim。

## 接入和边界

- `board33.patch` 只在 drivers/Kconfig 与 drivers/Makefile 接上带条件的目录。新目录由 `prepare33.py` 对固定 V1 输入先应用 C29、再应用 C30S，核对 14 份文件；没有更改厂商驱动、设备树、原配置片段或启动链，也没有混入 virt 适配、C5 重复实现、C31/C32J 合成测试、来宾或模块。板级配置差量只有 `CONFIG_XNL49_DIPPER_FKI_DIAG`，布尔、默认关，依赖 QCOM、Xiaomi SDM845/E1N、ARM64/4K/VA39 和 SMP。
- 开启时，一个 late_initcall 位于第 7 级，最终映像中用一条 AArch64 RELATIVE 重定位指向 `run_fki49`。宿主对象有 27 个外部 Linux 引用。29 个全局定义不等同于 29 个可用服务，更不是完成度；包括 C29 的 13 项、C30S 的致命信号谓词、版本/能力查询、拒绝或未实现项以及内部诊断函数。没有这些接口的模块导出。逐指令核对 `fki_version()` 和 `fki_fault_register()` 仍返回 -95，`fki_caps()` 返回 0；无可执行来宾入口。
- V1 的 #812、#996（64+44 字节固定参考文本）和 #992 仅面向内核内建的 Linux 诊断。#992 只结束此次诊断。#810 不在本次板级版本内。字符串存在、函数可链接或静态调用关系都不等于这些操作已在真机执行，参考文本也不是 XNU 启动日志。
- 24 个追加 DTB 及顺序在这四阶段不变；其中 12 个 dipper（板号 50–55 × SoC 修订 0x20000/0x20001）。检查所有 dipper 的 USB0 开启且 high-speed、USB1 关闭、pshold 和 ramoops 节点开启。八个 USB 与重启相关厂商目标在四阶段摘要相同；检查 11 个最终符号以及 FunctionFS/ConfigFS、kernel_restart → machine_restart 和 arm_pm_restart 的关联。不推断运行时绑定。
- 在内核里确认默认 initramfs 为 132 字节 gzip，解开 512 字节 newc，仅 dev、dev/console、root；没有普通文件，因而没有 /init、adbd 或自动返航程序。必须另有已核验、无媒体的匹配 RAM 用户态和可观察的安全返回路径后，才谈实机测试；没有打包、重启或操作手机。

## 构建依据

交叉构建使用 Clang/LLD 19.1.7、LLVM_IAS 与辅助 GCC 7.5.0。命令来自留存的 `lineage-4.9.337-dipper-aoa-trim-source.zip` 配方（SHA-256 `da0cb8f25f33063ac6e8b0a26dcd9292358f4051f2b50d5cc188b22f4e661148`），没有借用其裁剪配置或修改。GCC 14 早期试编在非本诊断的厂商代码处因 -Werror 中止，不计作成功。未修旧驱动，未全局放松 -Werror，保留栈保护、PAN、KASLR、SELinux 等原始选项。

因可用空间限制，四次整核命令均追加 `KCFLAGS=-g0 KAFLAGS=-g0`；原版构建有 20 条 DWARF2 单节支持警告。另一路不带这两个参数，以原始 -g 严格编译了诊断对象和八个厂商目标，不是带完整调试信息的整核。两个诊断对象分别 262,064 / 17,224 字节，链接前各 SHF_ALLOC 节大小相同、总计 7,363 字节；不是运行内存测量。代码段仍有不同字节（.text 212、.init.text 11），不声称整个指令流等价。严格和紧凑版本分别核对了调用、引用、拒绝返回值和初始化接线。

工具下载地址、长度、版本及散列在 `toolchain.json`。Debian trixie 13.8 的 InRelease（2026-11-21）用 sqv 与系统 Debian archive keyring 验出三份签名，随后核对索引和 8 个包。两个 GCC 辅助归档按官方 kernel.org HTTPS 发布清单及固定 SHA-256 复核；这里不声称验证过发布者的 PGP 签名。十个本地隔离工具还核对了执行路径、文件摘要和版本。不需要修改系统安装。

## 离线复核

解压后进入包内目录，使用 Python 3.10+：

```sh
sha256sum -c SHA256SUMS
python3 -IB audit33.py
python3 -IB negative33.py
```

这会重验元数据一致性，并将 24 种篡改过的记录逐一代入审计。构建中另有用本树 conf 做的 11 个隔离条件测试和 16 个解析/配置反例。它们不是启动次数，不替代重新编译。

## 从源重建

本包是增量，单独保存以下受检输入；脚本不自动下载。使用新的、无空格的绝对路径、x86-64 Linux、Bash、标准 4.9 内核构建依赖（含 GNU make、gcc、bc、tar、gzip、git、dpkg-deb、sqv、Debian 归档公钥环）和足够的可执行工作盘空间。

1. 备妥 `inputs.json` 中 12 个按键名平铺的授权输入，源位置见 C29 的 sources.json，包括 AFK-surf/xnulinux 修订 `86cd8e53fa486995955ea5b564d11f0d4c0f7ff5` 的固定源片段。备妥 C29、C30S 私有增量包以及以上 Lineage 提交的 tar.gz，整包哈希见 result.json 的 target。输入错误会停止。
2. 另在空目录 TOOLS 中按 toolchain.json 的 inputs 键名放齐 13 个原始文件，保持原始字节。滚动镜像若换版会校验失败，需使用对应留存文件或匹配的官方快照，而非改写散列。

```sh
set -eu
export TOOLS=/absolute/staged-tools
python3 -IB tools33.py "$TOOLS" --archives-only --compare toolchain.json
for pkg in clang-19 llvm-19 lld-19 libclang-cpp19 libclang-common-19-dev libpfm4 llvm-19-linker-tools libllvm19; do
    dpkg-deb -x "$TOOLS/$pkg.deb" "$TOOLS/llvm"
done
tar --no-same-owner --no-same-permissions -xJf "$TOOLS/aarch64.tar.xz" -C "$TOOLS" gcc-7.5.0-nolibc/aarch64-linux
tar --no-same-owner --no-same-permissions -xJf "$TOOLS/arm.tar.xz" -C "$TOOLS" gcc-7.5.0-nolibc/arm-linux-gnueabi
export INPUTS=/absolute/v1-inputs
export DIPPER_TAR=/absolute/lineage-aa8adfe9.tar.gz
export C29_ZIP=/absolute/Mi8-FKI49-C29-Linux-readiness-source.zip
export C30S_ZIP=/absolute/Mi8-FKI49-C30S-Linux-worker-cancel-source.zip
export OUT="$(mktemp -d)/fresh"
bash build33.sh
python3 -IB audit33.py "$OUT/proof/result.json"
python3 -IB negative33.py "$OUT/proof/result.json"
```

`build33.sh` 汇集本次分阶段执行的命令，用独立输出目录区分严格对象和整核。实际记录来自经过输入校验的独立构建副本，不代表又从这个 ZIP 从头执行过一次整套编译。构建路径、宿主环境或目录枚举顺序可能使不同重建之间的整份镜像摘要变化；复核的是同一构建树中不同开关状态的关系，而非承诺异机逐字节一致。若校验失败应保留失败证据并核对输入，不应跳过检查。
