# 小米 8（dipper）上游来源

| 用途 | 上游及固定版本 | 在本仓库中的范围 |
| --- | --- | --- |
| 小米 8 Linux 宿主与板级驱动基线 | [LineageOS SDM845，lineage-22.2，aa8adfe9](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/tree/aa8adfe9bf212c6e93238a86980b4024da4f819a) | Linux 4.9.337；配置由 vendor/xiaomi/mi845_defconfig 与 vendor/xiaomi/dipper.config 组成。 |
| XNU/Linux 宿主架构与 FKI 接口参考 | [AFK-surf/xnulinux，86cd8e53](https://github.com/AFK-surf/xnulinux/tree/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5) | 这是接口和实现参考；本仓库中的适配与诊断是独立改动，不表示已完整实现上游 FKI 或成功启动 XNU。 |
| XNU 源码参考 | [Apple Open Source XNU 8796.121.2，c54f35ca](https://github.com/apple-oss-distributions/xnu/tree/c54f35ca767986246321eb901baf8f5ff7923f6a) | 此版本见 [Firehose 诊断记录](dipper-xnulinux/xnu/firehose-s69/README.md)，不代表所有实验使用同一个 XNU 版本。 |

以上是小米 8 路线，不是平板 Android GKI 路线。上游代码及派生文件以各自所附许可证和源文件声明为准。
