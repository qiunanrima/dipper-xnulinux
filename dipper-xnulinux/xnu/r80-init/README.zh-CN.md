# R80 · 内建入口的有界静态契约

**结论**：真实 Linux 侧 xnu_main.c 仅编到一个 ARM64 ET_REL 对象。既没有生产链接，也没有执行入口。这里复核的是首次调用时从 xnu_init 到镜像取得过程及失败归还；只把下一步的 macho_load 与 fki_random 标为边界，不展开实际装载、执行或更深层回收。AFK 参考工程对应 XNU 12377.121.6，并非用户目标 8796 的生产配置。

## 证据分层

- [AFK 固定原件](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/xnu-ko/xnu_main.c#L2528-L2672)，[接口声明](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/fki-ko/fki.h)，[Linux 侧参考提供者](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/fki-ko/fki_common.c)。xnu-ko/Makefile:3–5 的构建单元是原模块的四个对象；R80 只是用 C33D 内建编译记录验证首个 TU。没有将上游的模块构建声明改成生产内建。原文件的许可证标记与生产合入条件也不能由单对象实验推定。
- contract.tsv 仅取有界调用链，列名和类型来自审核记录，不打包原头文件或实现。BL 是该函数机器码内实测的静态直调点，并非运行次数；6 个 log 调用点包含辅助函数内联。三个清理接口不在 xnu_init 的直接 BL 中，而是该对象的非弱未定义引用，再以源码确认归还条件。单独的 macho_load 在 xnu-ko/macho.h:35 声明，非 FKI，本对象未定义；不能把完整链接理解成仅此表齐备。
- 4.9 C33D 的 drivers/Makefile:187、drivers/Kconfig:222、drivers/dipper_fki49/{Kconfig,Makefile} 只选择诊断对象组 fki49_port、readiness49、supervisor、drain、signal49。表中仅 fki_version、fki_caps、fki_log 在该组有同名定义。前两者是明确拒绝和零能力，后者为 pr_info；不是生产能力。其余 8 项无该组定义。板端 fki49_priv.h 包含的 upstream_fki.h 与 AFK 参考头逐字节一致，同一头并不证明行为等价。readiness49.c:114–119 还要求版本拒绝且 caps=0，否则返回 -EPROTO。
- B66 是另一份隔离记录，不是 C33D 构建图。其五项实验只见 random_wait、chan_open、blob_get、blob_put 四个强候选，缺 chan_close；outside_five 只表示未列入该五项。wait60.c 先校验原 owner；锁内未就绪直接 -EAGAIN，不是无条件可睡眠的冷等待。open63.c 只转交已授权的 0 号通道测试。candidate64.c、typed59.h、j50-local.h 的获取与返还用 64 字节样本和指针标签，不是实际镜像。此处不评价任何其他批次的独立候选。

## 首次进入时的条件和回收

1. xnu_main.c:2579–2599 要求版本 5。C33D 为 -95，按原代码**若调用将先返回 -22**，下列均为条件分析，不是实测执行。在版本满足的前提下仍需内存范围、UUID、能力约束检查；不改变任一条件。等待要求可睡眠进程环境，已就绪返回 0，否则等待或传回中断错误（4.9 drivers/char/random.c:115–138）。wait 失败直接返回原始负错误码，无新句柄。
2. :2600–2610 可选 ramdisk、trustcache 先逐一获取，再打开必需的控制台 0。仅在成功后记录 console_open。打开失败只归还已成功取得的资源，不关闭从未打开的 0 号端。这里的控制台标志不等于 :169–171、:706–712 由另一路使用的通道位图。
3. :2611–2633 四个可选文件的语义不同：keystore 与 input_in 获取 NULL 只记日志；有请求的 disk、hostdisk 获取 NULL 则 -2 并清理。即使不传这些文件，原对象也保留相应符号依赖。之后才是必需的 image 获取。参考 fki_common.c:54–72 只有成功才写入数据、长度和句柄。若首轮无其他选项、打开 0 后未取到镜像，则归还控制台，不应归还一个从未取得的镜像句柄。
4. :2560–2570、:2659–2661 失败路径按持有状态先归还 image、ramdisk、trustcache，再关闭 hostdisk、keystore、disk，清空事件引用并按独立位图回收其余通道，再仅在 console_open 已置位时关闭控制台，最后关闭 input_in。三个释放 API 均返回 void；调用方无法通过返回值确认回收，不得把调用次数当作回收证据或在失去 owner 后重试。首次进入且未完成镜像获取时无旧客体资源；不把这份限定表当作完整销毁路径。
5. :2640、:2649–2651 跨过取得镜像边界后，另有非 FKI 的 macho_load，并且实际随机字节的 fki_random 不等于此前 fki_random_wait。两者均非本次运行成果。

## 4.9 全内建的三个必须分开验证的条件

- **启动时序与身份**：R80 证实 .initcall6.init 指向真实的 .init.text xnu_init。include/linux/{module.h:87,init.h:209–217}、include/asm-generic/vmlinux.lds.h:727–730 规定第 6 级先于第 7 级。C33D supervisor.c:43–56、84–108 的诊断 worker 在第 7 级才建立，完成后即 stop 并检查 owner 清空；它不是第 6 级的调用线程。B66 的 owner-check.h:160–173 另要求原线程、已 go、CPU0 等。换初始化级别不能转移调用者身份，也不能把冷等待挪到诊断热插拔读锁里。init/main.c:860–861 迭代不以单个 initcall 的返回值作为整个系统成功条件；普通 Linux 启动不等于该入口成功。
- **资源可见性**：drivers/base/firmware_class.c:1179–1195、1781 与 init/initramfs.c:680 表明原生加载器及 rootfs 初始化可能早于第 6 级，但 init/main.c:886–887、1037–1055 显示其早于可选的 prepare_namespace 及普通 /init。C33D 的 EXTRA_FIRMWARE 和 INITRAMFS_SOURCE 均为空，支持外部 initrd。无法据此证明文件存在或不存在；helper 已启用不等于用户态供应者已就绪。没有读取镜像、固件或设备。合法输入应在实际调用上下文中验证来源、可见性、生命周期与失败界限。
- **代码寿命和成功清理**：init/main.c:963–974、arch/arm64/mm/init.c:494–504 在运行普通 /init 前已释放、取消映射初始化区，不能留存原 __init 指针供用户态稍后唤起。xnu_main.c:2657 成功直接返回 0；:2664–2670 的模块退出在内建时不能充当清理，见 include/linux/module.h:96–99、arch/arm64/kernel/vmlinux.lds.S:118–121 丢弃 EXIT_CALL。必须先确定真正长期有效的生产生命周期、失败与正常停止各自的归还责任，不能借用诊断线程或假设可卸载。

最短后续验收是生产侧可审计的构建与生命周期契约：独立于诊断的正式构建项和合法输入；同一获准的调用上下文覆盖获取与归还，拒绝未满足授权或供给条件；失败和正常停止都有可观察的一次性清理。当前证据无法满足，所以未链接、未注册、未执行，未更动任何保护或协商，不加空实现。

## 复核方式

外部依赖：R80 原包解压目录（SHA256 98c4b1d46f56121031737178f78a73c69d925915dcb26427e806a85a1336b0cf 指原 ZIP）、同版 AFK 源树、带 source 引用的 C33D 输出目录、B66 隔离证据目录、上游参考 fki_common.c 文件。inputs.json 中的 38 个标签只记录相对名及 SHA，不附原件。脚本仅核验输入、源码锚点和既有 R80/B66 记录，重新生成表格；不调用原包脚本、不读取设备、不调用命令行编译器或链接器。详细语义是上方的人工核对，非自动证明。

```sh
sha256sum -c SHA256SUMS
python3 -IB check-init.py "$R80_DIR" "$AFK_ROOT" "$C33D_O" "$B66_DIR" "$AFK_COMMON_C" | cmp - contract.tsv
```
