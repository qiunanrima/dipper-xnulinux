# 只读证据索引

以下为同一固定提交的 24 个源码位置。编号对应 README.zh-CN.md。

1. [公开属性没有引用数](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L377-L389)
2. [查找、实际尝试、成功增加引用与失败出口](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L929-L991)
3. [释放及最后一份引用](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L1032-L1052)
4. [移除与生命周期边界](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L1853-L1875)
5. [打开本身会申请引用，不能拿作探针](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L1345-L1364)
6. [订阅不是申请引用](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_notif.c#L61-L84)
7. [ICNSS 的 modem 注册位置](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/icnss.c#L2974-L2988)
8. [同板 MPSS 路由，未列 PIL 标签](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/arch/arm64/boot/dts/qcom/sdm845.dtsi#L2346-L2354)
9. [无标签时禁用从该路请求 PIL](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/ipc_router_glink_xprt.c#L865-L873)
10. [仅在链路已到达后打开路由](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/ipc_router_glink_xprt.c#L649-L665)
11. [PIL 请求条件](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/ipc_router_glink_xprt.c#L481-L494)
12. [IPA 目标是 ipa_fws](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/platform/msm/ipa/ipa_v3/ipa.c#L49-L52)
13. [IPA 获取自身引用](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/platform/msm/ipa/ipa_v3/ipa.c#L5100-L5113)
14. [MPSS 电源回调进入 PIL 的路径](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/pil-q6v5-mss.c#L206-L221)
15. [描述符名称来自固件名称属性](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/pil-q6v5.c#L659-L662)
16. [modem 名及认证路径](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/arch/arm64/boot/dts/qcom/sdm845.dtsi#L1540-L1543)
17. [请求返回与 before_init_image 的证据边界](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/peripheral-loader.c#L1072-L1125)
18. [原有事件格式](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/include/trace/events/trace_msm_pil_event.h#L22-L40)
19. [直接查找和可选回退](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/base/firmware_class.c#L1179-L1194)
20. [回退中止有多种原因，-EAGAIN 不是确诊超时](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/base/firmware_class.c#L952-L974)
21. [重置后仍需等就绪并确认启动返回](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L820-L856)
22. [OFFLINING 为零值](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L113-L122)
23. [注册结构的初始清零](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/subsystem_restart.c#L1745-L1763)
24. [上游原有的重置日志](https://github.com/LineageOS/android_kernel_xiaomi_sdm845/blob/aa8adfe9bf212c6e93238a86980b4024da4f819a/drivers/soc/qcom/peripheral-loader.c#L1190-L1199)

## 已检查的公开基线文件对象（Git blob）

- `drivers/soc/qcom/Kconfig`: `b211394463557ca0e925323cbae7dbc0c41b872d`
- `drivers/soc/qcom/Makefile`: `f97258428c5a6437481acf65437684f42f30bba6`
- `drivers/soc/qcom/subsystem_restart.c`: `bf7d5f02f9e9ae80dac275d6d8dfe25f88752a5c`
- `drivers/soc/qcom/subsystem_notif.c`: `b79d988cc304e8efd3c654710adb21ce51013b4c`
- `drivers/soc/qcom/peripheral-loader.c`: `c5bfec0935795702f712673aa3b351a588e0a2f9`
