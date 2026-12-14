# 小米 8 · 4.9 内建候选 D49：文件盘服务与串行队列（v3）

这是 **Linux 宿主侧** 代码和测试。它不是 XNU 启动镜像，也不是可以加载的内核模块。目标是小米 8（dipper）已有的 4.9.337 / ARM64 / 4 KiB 内建方案，不是平板 GKI。

v2 相对 v1：保留完整 64 位操作号，防止高位被截断；内核端检查进程上下文和绑定线程，拒绝跨线程调用与释放；增加缺少读写操作表、关闭时刷盘失败及代次耗尽的回归。增加真实 dipper 配置的局部 Kbuild 验证入口。

## v3：宿主串行队列

本版新增 `d49_queue.c/.h`，只接受 Linux 内核内可信、已复制请求。生产候选由 `d49.c`、`d49.h`、`d49_vfs.c`、`d49_queue.c`、`d49_queue.h` 组成。**不要将两个 vmtest 文件或 D49_QUEUE_TEST 加入手机构建。** 不提供外部文件路径、设备节点、用户态接口或外部调用注册。原有 5 个 Linux64 调用号在宿主测试中使用，不代表完整 FKI 已打开。

1. **开盘**：`d49q_open` 在可睡眠的内核调用上下文接收只读临时根文件及可写数据文件。调用者保留文件引用直至打开返回。专用内核线程依序绑定两个文件，若第二个绑定失败，自动释放第一个引用。成功后，只有这个线程执行底层读写与刷盘。需要调用者保证独占、文件身份、大小和权限稳定。不同队列使用从未复用的非零 generation。
2. **入队**：`d49q_submit` 接受已复制的 40 字节读写结构或 8 字节容量/同步字段。固定 4 槽，每槽 1 MiB，预先分配总计 4 MiB 有效载荷空间，另有元数据、线程和页表开销。请求头及写数据在返回前复制；读取时只在取回成功后复制实际返回长度。入队成功才签发由 generation、单调 serial 和槽位组成的凭据。服务按获准入队的序号执行，**不按提交线程启动顺序**。未取走的回复也占用一个槽。满载返回 -EAGAIN，不会偷偷接受。
3. **取回**：`d49q_collect` 返回 0 只说明本地回复已被取走；还要查 transport 和对应的 result/status，不可把短传输当作完整成功。遇到 -ETIMEDOUT 或错误接收缓冲区时保留原凭据，**只重试取回，不能重发写入**。同时等待同一请求返回 -EBUSY；已取走的旧票 -ESTALE。显式传空回复指针会放弃已完成的结果，并不取消 I/O，避免对写入和同步这样做。
4. **关盘**：`d49q_shutdown` 在锁内停止接单，随后由工作线程排空所有已接请求、必要时同步脏数据、归还引用。同步和 VFS 读写不占用队列锁。关盘未完成时 finished=false；若这是等待超时，继续等待同一个队列。finished=true 且返回 -ETIMEDOUT 表示底层同步已报超时并结束，不能误作可重试的等待超时。关盘返回的是关闭/锁存的同步错误，不代替每个请求的状态，须取走所有回复。最后由调用者先停止全部并发 API 用户，独占调用 `d49q_destroy`；仍有未完成或未取回请求时返回 -EBUSY。
5. **时间边界**：等待参数为 jiffies，0 表示查询；超过 MAX_SCHEDULE_TIMEOUT 会被拒绝。等待限额不包含申请锁、分配、拷贝、绑定、线程回收等耗时，不能中断正在阻塞的 VFS 请求。没有声称是真机性能、掉电恢复或永不阻塞。

### 本轮并发实测如何读

- 在独立 4.9 内核内，用已有两个 ramfs 合成普通文件验证 1 MiB 复制、提交后立即覆盖源数据、同步、回读、只读拒写、先关闭后取回和引用计数。ramfs 同步是 noop；ext4 重开测试另见文末，属于用户态，不是虚拟机内的 ext4。
- 错误与时序由 **仅测试内核启用** 的受控后端注入，不是实际盘损坏：先卡住第一笔写，再以同时放行的 3 个内核线程提交；核对队列满、同票竞争、等待超时、关盘停止接收、放行后按序完成 4 笔写、单次刷盘和关闭。短读只复制 7 字节，其余 57 字节保持不变。注入 ENOSPC 后验证后续写被拒绝、错误锁存可见；另验底层同步返回 ETIMEDOUT 与等待超时的区别。
- 日志 `D49Q PASS checks=87` 分为文件 34、并发 33、错误路径 20。外层 `D49 disk PASS checks=30` 包括 29 个旧断言和 1 个队列总结果，不能再把这一项重复计为独立用例。C29 验证仍须通过，版本返回 -95、能力位 0、准入 0，Linux 才到 PID 1。单/双核模式为 STTCG；4 核模式单独使用 MTTCG。

## 可复用边界

- `d49.h`、`d49.c` 是同一份内核/用户态 C 分发器，接收 Linux 侧已复制的定长请求和可信、独立的有界缓冲区。请求中的指针字段只作为 64 位令牌校验，不转指针，不映射或运行来宾。令牌相等不代表所有权已经成立；上层应先验证所属请求，再提供有界缓冲区。
- `d49_vfs.c` 使用小米 8 的 4.9 旧签名：kernel_read 的 offset 在第二个位置，kernel_write 末参是按值的 offset，整盘同步走 vfs_fsync(file, 0)。只接已有普通文件引用，不提供路径打开、用户态 ioctl、公开符号或设备节点。用 get_file/fput 管理服务自己的引用。
- `d49_fd.c` 是校验语义的 Linux 用户态普通文件后端，使用独立持有的 CLOEXEC 引用和 pread/pwrite/fsync，不是实际 Android 内核里的服务进程。
- `d49_vmtest.c` 只用于 VM 夹具，须显式 d49test=1。仅接受初始 ramfs 上固定命名、常规文件、精确长度、匹配标记的两个合成文件。关闭时不解析路径。不要在真机或生产内核中包含此文件。
- 双盘是上游已有的两个**不同种类**的入口：994/995 是 hostdisk（md）读写及容量；本实现固定为只读临时根盘，写入返回 -EROFS。820/821/823 才是 XnuDisk 块盘的读写、容量、同步。本方案不把 md 宣称为第二个通用 APFS 块设备；若以后需要两块独立 APFS 块盘，要另做双方协议。
- 后续可由可信的普通 Linux 进程上下文提供两份独占、固定长度、预分配的普通文件，例如位于可用 ext4 数据目录的只读引导文件和可写数据文件。服务不解析 APFS、不挂载、不格式化、不打开原始块设备；是否可访问、实际耐久性、性能都尚待目标设备另验。

## 契约

固定 [AFK-surf/xnulinux 86cd8e53](https://github.com/AFK-surf/xnulinux/tree/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5)。FKI 版本 5 和 Linux64 ABI 版本 8 是不同的编号。下列 5 个调用号不是 5 个新增的 fki_* 符号。

| Linux64 调用 | 入出字段 | 无盘时 |
| --- | --- | --- |
| 820、994 | 40 字节，write/off/len/buf/result，偏移为 0/8/16/24/32，最后一项有符号 | result = -ENXIO |
| 821、995 | 8 字节 u64，总字节数 | 0 |
| 823 | 8 字节 s64，0 或负错误码 | -ENXIO |

最大请求 1 MiB，最多每段 256 KiB。普通磁盘按 512 字节的倍数接受，至少 8192 字节。请求使用字节偏移：XnuDisk 会在 4096、512 位置分别尝试 **8 字节** GPT 标记，不能将请求长度强制对齐到扇区。系统盘 md 也采用同样的本地容量和请求上限，这是为合成夹具加的更严格策略，不是对全部 md 工作负载的兼容承诺。

**调用者责任**：每个 d49 对象仅允许一个串行、可睡眠的 Linux 宿主拥有者，文件和窗口由其独占；不可并发改尺寸、改状态、替换指向、在中断或外部上下文调用。busy 仅拦截同线程重入，不是锁。内核对象持有一个所有者 task 引用，必须由同一线程在退出前调用 d49_end 归还；可睡眠性检查不能替代上层调度与串行排空。真实 XnuDisk 的同步能和读写并发，v3 的 d49q_* 层已经在 Linux 内核测试中负责串行执行和关盘排空。不可直接将 d49_call 挂入来宾入口。

1. 对象置零一次；用非零且严格递增的 generation 和版本 (5,8) 调用 d49_begin。每次操作携带同一 generation。
2. 绑定只读 ROOT / 可读写 DISK，通过 d49_bind_file 或 d49_bind_fd。拒绝同一 inode、非普通文件、O_APPEND、O_DIRECT、O_PATH、错误模式与不适配的 4.9 操作表。每段重新核对身份与容量，防止失效的预检查被误作有效；这不能替代对并发写者的排除。
3. d49_call 返回 0 表示已经填写回复，不等于传输成功。无效代次、错误帧长、未知调用直接返回本地错误，不写回复。短传输按已完成字节数返回；首段失败返回负 errno，后段失败保留已完成长度。上层必须将任何非完整长度视为该块请求失败，不能将短读尾部当作有效数据。写入可能部分生效。只对 EINTR 做有限重试，不提供文件系统阻塞时限。
4. d49_end 在脏数据存在时补同步并释放引用。同步错误在本代锁存，拒绝后续写，关闭也返回原错误。关闭后旧请求 -ESTALE。close 与 fput 由服务负责释放自持引用，close 不充当刷盘保证。

## 复现

源码包不带 Linux 树、上游源码、编译器、镜像或用户资料。解压后在包目录执行：

```sh
sha256sum -c SHA256SUMS
# 仅本地普通文件，最小依赖 GCC；这条不做上游头文件对照。
mkdir -m700 local-test
gcc -std=gnu11 -O2 -Wall -Wextra -Werror d49.c d49_fd.c test.c -o local-test/check
(cd local-test && ./check)
```

严格版需要上述固定提交的五个公开文件复制到同一 ref 目录，脚本先核对全量 SHA-256。

| 上游路径 | 本地文件名 |
| --- | --- |
| fki-ko/fki.h | upstream_fki.h |
| fki-ko/fki_common.c | fki_common.c |
| xnu-patches/include/linux64_abi.h | linux64_abi.h |
| kexts/XnuDisk/XnuDisk.cpp | XnuDisk.cpp |
| xnu-ko/xnu_main.c | xnu_main.c |

```sh
# 需要 Python 3、gcc、aarch64-linux-gnu-gcc 及对应静态 libc、qemu-aarch64。
# 交叉 sysroot 非系统默认时可设置 CROSS_FLAGS=--sysroot=路径。
sh check.sh ref host-out
python3 -IB abi-negative.py ref
```

板级局部验证只编入分发器、串行队列和 VFS 后端，不引入 VM 测试和外部路径入口。请使用固定 LineageOS 提交的干净、已解包内核树作为 VENDOR；脚本只在新建独立目录构建，并核验 mi845_defconfig、dipper.config、合并后的 .config，以及 10 个自有全局函数、4 个必需 VFS 依赖和 2 个线程依赖。需要 Linux 4.9 兼容的 AArch64 和 arm-linux-gnueabi 交叉工具、bc、make 和 GNU binutils。编出 built-in.o 并不等于已链接整机镜像。

```sh
sh vendor-build.sh "$VENDOR" "$PWD/ref" "$PWD/dipper-local"
```

4.9 复现另需之前 **C29 的独立 Linux 测试目录**（含 linux、out、raminit/ram.cpio），非真实开发仓库。依据为 LineageOS/android_kernel_xiaomi_sdm845 aa8adfe9bf212c6e93238a86980b4024da4f819a，已有隔离 virt 配置和 C29 诊断；并非小米 8 的实机 defconfig。还需 aarch64-linux-gnu-*、arm-linux-gnueabi-*、bc、qemu-system-aarch64 和 C29 构建依赖。请用干净、不含空格的新输出目录，禁止传入现有工作目录作为输出。QEMU_DATA 可指向本机 QEMU 数据目录。

```sh
# 快速回归仅接受 SHA 一致的 C29 可重定位对象，重建测试对象、两次 kallsyms 和测试 Image。
sh fast-check.sh "$C29" "$PWD/quick"
python3 -IB vm-test.py quick/disk-Image "$C29/raminit/ram.cpio" disk
python3 -IB vm-test.py quick/disk-Image "$C29/raminit/ram.cpio" smp
python3 -IB vm-test.py quick/disk-Image "$C29/raminit/ram.cpio" control
# 完整 Kbuild，单独影子树和输出；原 C29 源目录只作只读编译输入，需保持可用。
sh vm-build.sh "$C29" "$PWD/fresh"
python3 -IB vm-test.py fresh/disk-Image "$C29/raminit/ram.cpio" disk
python3 -IB vm-test.py fresh/disk-Image "$C29/raminit/ram.cpio" smp
python3 -IB vm-test.py fresh/disk-Image "$C29/raminit/ram.cpio" control
```

## 不要误判

- shmem_file_setup 在 C29 中能返回文件，但 CONFIG_SHMEM=y 且 CONFIG_TMPFS 未启用，旧内核 mm/shmem.c 的读写与同步操作没有编入。首轮在第 14 条写入断言停止。最终改为使用原配置已具备的 ramfs，并增加文件能力检查。ramfs 的同步是 noop_fsync，验证的是分发、错误处理和引用生命周期；另外通过 C29 的线程接口创建一次独立 Linux 线程，确认非所有者不能读取容量或释放引用。此处未启用 TMPFS 是测试底座配置，不代表实际小米 8 配置，**不证明掉电持久化**。
- 既不新增外部入口也不改变原有 FKI 版本、能力或准入判定。没有将 fki_file_open/rw/sync/close/pwrite 注册进实际运行中的 XNU；不含 guest 切换、映射或跨上下文拷贝原语。
- 验证结果见 evidence.json；Linux-only 虚拟机跑通不表示手机成功，更不表示已启动 XNU。

## v2 关闭后重开验证

用户态回归另在隔离目录的 ext4 上预分配 1,056,768 字节普通文件。向中间 1 MiB 写入合成数据，执行 823 同步，释放对象并关闭**全部**文件描述符。用只读描述符重新打开同一 inode，独立 pread 核对整个文件、两侧各 4096 字节保护区；再以新代次绑定为只读根盘，确认拒写、回读逐字节匹配。此项证明重开后的内容一致性，不等同断电恢复，也没有读写手机的 /data。运行上述用户态测试默认包含此项。
