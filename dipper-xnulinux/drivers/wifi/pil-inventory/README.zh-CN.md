# 小米 8（dipper）4.9 的 Wi‑Fi：先验证 MPSS 冷启动文件供应

**结论：v14 没有证明 MPSS 首次请求得到响应，不能据此断言 Wi‑Fi 芯片坏了。** 现有两次快照相隔约 11 秒，均见 PIL、SMEM、IPCR、ICNSS 已绑定、modem 为 OFFLINING、计数 0；未观察到 WLFW 公告、无线接口或已覆盖的用户态 fallback 项。项目已检查的 127 条 initramfs 静态清单没有显示固件供应者。清单只说明这一份打包内容，不覆盖运行时其他挂载、内建资源、请求方或短暂事件。此处未读取设备，未打开任何字符设备，未修改已有镜像、分区或仓库。

## 最小核对顺序

1. **确认请求有没有发生，再判断是哪一件缺失。** 4.9 的公开状态枚举从 OFFLINING=0 开始。注册时内存清零，状态节点直接返回该字段；尚未启动和停止中的某一刻都可能读到相同的值。首次引用会走启动，最后一个引用释放会走停止；必须分别确认是否存在合法请求者、是否一直持有。不要打开 modem 字符设备作探针，打开本身会改变状态。[39–45]
2. **核对同一次启动的搜索路径及可用时刻。** Lineage 的 dipper 配置将手机自身的 modem 分区以只读 VFAT 挂到 `/vendor/firmware_mnt`，再把 `/vendor/firmware_mnt/image/` 加入 ueventd 搜索列表。内核直接搜索的顺序是自定义目录、`/lib/firmware/updates/<release>`、`/lib/firmware/updates`、`/lib/firmware/<release>`、`/lib/firmware`。只有挂载点、没有可用的搜索路径或响应者，不能视为供应已接通。直接搜索没有命中时才可能走用户态 fallback；机型 defconfig 开启该开关，驱动默认超时 60 秒，但最终 v14 配置、等待时长和有无响应者未获证实。一次找不到可选文件也可能先等待；11 秒间隔的两点不能排除延迟，也不能证明正好发生了等待。[05–06,32–38]
3. **区分实际加载格式。** 同板 Mobian 报告是 Dipper new MP v2.1、6.12.91，供参考而非 v14 结果。droid-juicer 配置从 modem 分区的 `image/` 取 `modem.mdt`、`mba.mbn`、`modemr.jsn`、`modemuw.jsn`、`wlanmdsp.mbn`；主线 DTS 最终引用厂商目录下的 `qcom/sdm845/dipper/modem.mbn` 和 `mba.mbn`。4.9 走 PIL 分段件，不是直接读取主线合并的 `modem.mbn`。不要按目录名或文件扩展名互相替换。[01–04,14–21]
4. **只核对冷启动必要清单。** 4.9 同板的正常 self-auth 路径为：首次有效引用 → `modem.mdt` 与表项检查 → 初始化回调查 `mba.mbn` → 可选 `msadp`（没有可继续，不需要添加）→ 原有元数据校验 → 分段请求与原有校验 → 等待子系统就绪。依据 v14 所报不含 `qcom,mba-image-is-not-elf`，不采用旧的 `mba.b00` 名称；固定区热复用可能跳过重新获取 MBA，本检查器仅覆盖冷路径。MBA 上限 1 MiB。分段只针对非哈希、内存长度非零的 PT_LOAD 且文件长度非零，实际字节数应等于文件长度。名称为 `modem.b%02d`，编号是原始表下标，至少两位，不重新编号，不假设连续；顺序加载按驱动排序后的布局，清单按下标显示**不是请求时间顺序**。没有本机已核对的表项摘要，不能宣称固定的 b00 到 bNN 范围。[17–31,42–44]
5. **另查远端取件，不能和首轮 PIL 混为一谈。** Android 的公共配置有 MPSS 只读 RFS 视图，默认指向 `/vendor/firmware_mnt`，也允许机型覆盖；共用 init 声明 qrtr-ns、rmt_storage、tftp_server、pd-mapper 和 pm-service 为 core，cnss-daemon 是 late_start。这里只核实声明，未证明所有服务都是首轮必需，也未证实具体哪个客户端持有引用。两份 JSN 是服务映射候选，`wlanmdsp.mbn` 是远端取件候选，不能把它们列作首轮主机 PIL 必需件。主线 pd-mapper 依赖 remoteproc 的枚举方式，主线 tqftpserv 有自己的路径翻译；两者不能直接当 4.9 现成实现。其他设备有 [远端取 WLAN 文件的实测](https://lists.buildroot.org/pipermail/buildroot/2026-October/813791.html)，不能当作本机已发出同样请求的证据。[02,07–13,52–53]
6. **确认哪个环节通过。** 常规 ICNSS 路径先订阅，再等 WLFW 服务（0x45、v1、实例 0）到达并连接，之后区分真正的 FW_READY 通知、驱动 probe 和网络接口出现。不能由绑定倒推已收到通知，不能凭接口出现宣称已联网。本包没有 RF、QMI 或任何设备交互。[46–51]

### 现场已有证据如何最小化补充

- 先用已有的**脱敏**构建记录核对 v14 最终固件加载开关、搜索目录类别和供应时刻；名称与长度清单要来自同一版、同一来源。缺哪项就填 unknown，不猜。只需归约结果，勿带设备标识、网络信息、校准数据或原始日志。
- 若无合法请求者/持有者证据，停在生命周期未证实；若已确认首请求，再对齐首次响应是成功、未找到、超时还是没有覆盖。先定位第一个缺证据的环节，不把后续缺项自动算作独立驱动故障。
- 若确认上电和子系统就绪，下一轮再按现有脱敏状态记录分辨路由、远端只读取件、服务到达、FW_READY 和接口。未采样不是失败。不要以额外启动、加载、改校验、扫热点或下载固件来填空。

## 离线工具（Python 3.9+ 标准库）

```sh
python3 -IB test_supply.py
python3 -IB matrix.py
python3 -IB check_supply.py < synthetic.json
python3 -IB check_supply.py < v14-unverified.json
```

检查器只接受标准输入中的单个 UTF‑8 JSON（≤64 KiB），不读取固件、ELF、路径、设备或网络。测试只读随包示例并在本地进程中核对。退出码：0 = 归约清单自洽，**不代表硬件就绪**；2 = 格式拒绝；3 = 证据未齐；4 = 明确不一致。同一份输入有多个问题时，输出同时保留 conflicts、unknowns、advisories。v14 示例返回 3 是预期结果；它是把旧快照中无法确证的维度标为未知，不是读取了新数据。synthetic 全是模拟数字。

| 输入字段 | 如何填写 |
|---|---|
| schema、origin | 固定 mi8-v14-cold-inventory-v1；synthetic 或 redacted-observation。来源由交付者声明，程序不验真。 |
| source、route、on_time | 来源类别 modem/image 或 unknown；可见渠道 kernel-search、uevent-helper、not-provided 或 unknown；请求前可用且保持可见 yes/no/unknown。仅未观察到不能填 not-provided。 |
| owner_ref、fallback | 引用持续性 held/released/unobserved/unknown；fallback 行为 off/responsive/no-responder/unknown。不能用 OFFLINING 推断其中任何一项。 |
| files、inventory_complete | 单个候选供应视图中允许的基名 → 字节数；完整布尔值只适用于此视图。非全量样本中缺项不能当作文件不存在。 |
| phdrs | 已复核的完整表摘要，按原始下标排列，hash 优先分类，其他两类为 load/other；mem、size 是内存和文件字节数。没有完整对应表就填 null。最多 256 项是本工具的预算，不是设备限制。 |

工具只复核名称、长度、表头最小长度与声明的生命周期是否自洽。它不接受二进制输入，不验证实际表项、内容、地址、签名、来源真伪、服务进程、时序真伪、传输或硬件状态。仅供复查，不生成加载命令，不修改手机。对照来源见 [SOURCES.md](SOURCES.md)。
