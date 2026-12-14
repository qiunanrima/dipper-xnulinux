# dipper-xnulinux

小米 8（`dipper` / SDM845）的 Linux 4.9 与 XNU 集成实验。这里归档可公开的源码、补丁、测试和历史诊断产物。**还没有验证 XNU 经 Linux 4.9 在小米 8 真机启动**，也不是可刷入的发行版。

## 源码

- [Linux 4.9 宿主与板级诊断](dipper-xnulinux/linux/)，基线为 [LineageOS SDM845 · `aa8adfe9`](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/tree/aa8adfe9bf212c6e93238a86980b4024da4f819a)。
- [驱动候选和测试](dipper-xnulinux/drivers/)，含显示、触控、音频、Wi‑Fi、蓝牙和 ION 的相关材料。编译或离线测试通过不等于真机驱动可用。
- [FKI 接口实验](dipper-xnulinux/fki/)和 [XNU 参考与验证](dipper-xnulinux/xnu/)。FKI 未完整接入；此仓库不提供可运行的 iOS/macOS 镜像。

[源码目录说明](dipper-xnulinux/README.md)列出了上游来源。源码与补丁沿用各文件和上游项目的许可证。

## 下载

[GitHub Release](https://github.com/qiunanrima/dipper-xnulinux/releases/tag/dipper-linux49-diagnostics-20261214) 提供两份 4K 和一份 16K 的 Linux 诊断包、最小测试 ramdisk（含构建源码）以及带 `su` 的锁定模板。附件旁有 SHA-256 清单。内核诊断包不是 Android `boot.img`，不要把它直接刷进分区。

## 带 `su` 的 ramdisk

[下载锁定模板](https://github.com/qiunanrima/dipper-xnulinux/releases/download/dipper-linux49-diagnostics-20261214/xnl49-owner-su-locked-template.zip)。它是叠加包和本地封装工具，不是能单独启动的镜像，也不含预设的所有者密码。

1. 在 Windows 解压模板，准备已有的原版 `debian-adb-usbonly-shell-v7-photo-returnfix.cpio.gz`。Release 里的 **最小测试 ramdisk 不是这个基底**。
2. 在解压目录打开 PowerShell，运行：
   ```powershell
   python .\seal-owner.py --base "C:\path\to\debian-adb-usbonly-shell-v7-photo-returnfix.cpio.gz"
   ```
   按提示输入并确认自己的密码。用生成的 ramdisk 按既有流程临时启动，不写分区。
3. 启动后执行 `adb shell`，再输入 `su`（不加参数），并输入刚设置的密码。

封装后的 ramdisk 含密码验证数据，只留在本机，不要再上传。

## XNU 编译检查

Public compiler capability checks for open-source XNU using standard macOS GitHub Actions runners. See [Actions](https://github.com/qiunanrima/dipper-xnulinux/actions). CI 是编译能力检查，不代表小米 8 真机验证。

[上游项目、固定提交和适用范围](UPSTREAM.md)
