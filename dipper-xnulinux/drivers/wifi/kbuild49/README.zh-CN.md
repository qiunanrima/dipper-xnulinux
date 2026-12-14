# 小米 8 / Linux 4.9：MPSS 被动观察补丁的 ARM64 对象验证

**结论：补丁通过指定厂商树的局部编译与静态核对，不是整核、启动或无线功能测试。**
这份补充件复用 `Mi8-WiFi-MPSS-passive-v1-source.zip` 内原补丁，SHA-256 仍为 `24008afeb916c5e014367bc8c85fcc5db9d76718bb85ce88003453464f867fcb`。未把它合入任何工作分支。旧包保留了合成样本、判读工具及观察边界。

## 结果

| 阶段 | 编译对象数 | 观察器进入 obj-y | 结果 |
|---|---:|:---:|---|
| 原始基线 | 3 | 否 | 板级 .config 和 4.9.337-perf 版本匹配 |
| 打补丁，不配置新选项 | 3 | 否 | 仅新增未启用配置行；可执行节逐字节相同 |
| 显式开启观察 | 4 | 是 | 4 个内部观察函数局部链接全部解析 |
| 再关闭 | 3 | 否 | 配置、三个对象及合并对象与默认关闭组逐字节相同 |

- 默认组对原版：`subsystem_notif.o` 完全相同；`peripheral-loader.o` 6 处、`subsystem_restart.o` 7 处差异均位于 `__bug_table` 的源行号字段，逐项映射到了插入代码后的同一 C 源行。其余字节也逐一相同。**不能说三个原始文件哈希全相同。** 布局来自同提交的 [bug_entry](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/include/asm-generic/bug.h#L18-L33) 和 [ARM64 宏](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/arch/arm64/include/asm/bug.h#L23-L35)。
- 开启组：现有三个对象相对原版的外部符号差异只有观察引用。直接调用重定位仅增加 10 条观察和 1 条 `strcmp`；[原有的一次 request_firmware](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/peripheral-loader.c#L1072-L1085) 仍为一处，前后各有观察。新对象直接引用仅有两个自旋锁函数、`strcmp` 和 `scnprintf`，没有 initcall 或导出表。新属性名、0400 权限、show 指针、空 store 指针及其无写重定位均按**本次编译布局**复核。
- 四组分别由 `ld.lld -r` 做可重定位的局部链接。开启组相对基线净增 `scnprintf` 一个未解析内核依赖，内核共用依赖仍须整核提供；这不等于完成最终链接。完整对象哈希、配置差异和依赖见 `result.json`。
- 新增计数器会带来开销。静态结果只能证明指定构建下的代码、符号和属性差异，不能证明无时序影响。没有启动设备、读取现场数据、移动固件、触发请求或服务，也没有证明通信、固件认证、WLFW、无线网卡或 XNU 可用。不能从旧版 OFFLINING/0 推断本次已拿到引用。

## 离线复核

Linux x86-64，Python 3.10+，GNU Make/Tar、Git、常用构建依赖和系统头。需要约 250 MiB 临时空间，当前目录可写且不在仓库里。脚本在新临时目录仅展开编译所需源码，退出后清理；不联网、不获取工具、不安装、不触碰已有内核树。

1. 原始 [LineageOS/android_kernel_xiaomi_sdm845 固定提交](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/tree/aa8adfe9bf212c6e93238a86980b4024da4f819a) 的本地 tar.gz，SHA-256 `fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca`。GitHub 若重新打包，摘要不同会拒绝，不会改用主线或近似版本。
2. 与 C33D 相同的本地工具目录，`toolchain.json` 列出上游包 URL 和固定摘要。目录下 `llvm/usr/lib/llvm-19/bin/`、`llvm/usr/lib/x86_64-linux-gnu/` 来自 Debian 13.8 的 8 个 .deb；`gcc-7.5.0-nolibc/{aarch64-linux,arm-linux-gnueabi}/bin/` 来自 kernel.org 两个 helper 包。复核脚本只校验本地主工具可执行文件版本与摘要，不重做 APT 归档签名验证。
3. Debian amd64 `bc_1.07.1-4_amd64.deb`（包摘要 `d055a11f0f9c5f8fe78b31d502c01dfe46ddf9c24f753aaddadaaff95fcc75ad`）内的 `usr/bin/bc`，脚本单独校验它。

```sh
sha256sum -c SHA256SUMS
python3 -IB check49.py --source "$DIPPER_TAR" --tools "$TOOLS" --bc "$BC"
```

以 [mi845_defconfig + dipper.config](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/tree/aa8adfe9bf212c6e93238a86980b4024da4f819a/arch/arm64/configs/vendor/xiaomi) 执行 `olddefconfig`，基线 SHA-256 `27b2a44c9a9309b89ec2bb7757dba44f860e50738ba12e245db4017b1668249a`，4 KiB、VA39、PREEMPT、HZ100。非历史裁剪 v14 的完整配置。四组都用 Clang/LLD 19.1.7、LLVM IAS、GCC 7.5 helper，保留 `-Werror`，与 C33D 一样用 `-g0` 去调试段，不改目标配置或启用额外功能。仅指名下列目标；Kbuild 仍会自动构造必要的主机工具、头文件、vDSO。脚本另从真实 `auto.conf` 和驱动 Makefile 验证成员关系，避免把强制点名编译误当作默认参与链接。

```text
drivers/soc/qcom/peripheral-loader.o
drivers/soc/qcom/subsystem_notif.o
drivers/soc/qcom/subsystem_restart.o
drivers/soc/qcom/xnl49_mpss_watch.o    仅显式开启时
```

源码和复核结果不含设备样本、固件、私有镜像、运行日志或编译二进制。建议下一步只在实际目标 SDK 与完整裁剪配置下复核差异；此包不是可启动镜像。
