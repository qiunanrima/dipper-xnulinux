# 小米 8 · S69：核对 Firehose 单文件实际还缺哪些头

**结果：真实编译失败，没有产出对象。** 两轮从 Apple 原始公开源码重放，得到逐字节相同的收据。Clang 在 `firehose_buffer.c:84 → kern/debug.h:42 → TargetConditionals.h` 提交首条致命错误。第 42 行指按内核框架规则处理后的版本；源码是第 43 行。没有用到任何 Apple SDK 文件，没有执行、链接内核，也没有远程运行或设备操作。

- 基线读取 91 份 XNU 投影、6 份明确列出的 XNU 外部头和 3 份 libdispatch 项目头。原 Makefile 的 104 份候选投影中，13 份在当前搜索顺序下没有被打开。
- 分开运行只做依赖枚举的 Clang `-M -MG`，把找不到的名字列入依赖图。五轮分别补入 22、54、16、2、1 份有实际公开来源的头文件。每一份都复核原 Makefile 声明、干运行命令、输入和处理结果的 SHA-256；没有补假头，也没有为编译放宽任何错误。枚举的状态码不是编译成功。
- 最后真实 `-c` 的完整跟踪共见 195 份不同头（186 份投影、6 份外部头、3 份项目头），其中 73 份投影与源文件不同。这个数字包含首条错误后编译器仍然进行的处理，不代表 195 份头都能编译。原始 AvailabilityVersions 工具和 XNU 脚本实际生成两个配套头，核对散列后单独放置。内核分支没有读取它们。
- 当前依赖枚举最后只报一个名字 `TargetConditionals.h`。没有这个文件时，无法得知它自身的依赖、宏所选的后续分支或完整语义。因此不是在声称一个头就能解决所有问题。标准 iPhoneOS SDK 的普通头曾在独立 Apple 主机检查中显示存在，但本轮没有使用它。不可把整个用户态 SDK 加入内核搜索路径。
- 这是脱离平台的独立诊断，使用上游显式内核编译选项和 `arm64-apple-ios16.5` 参考目标，不是 Xcode 合成参数或小米硬件支持证明。只按 Apple 的叶级 make 计划核对 unifdef 输出，未执行完整的 Darwin 安装流程。未改变受保护的开发工具、SDK 或源代码。

## 离线重放

只使用这三个 Apple 官方公开源码归档，在空目录中各自展开，保留原始文件模式，不要添加 .git 数据。脚本自身不需要网络。

|项目|确切原始归档|SHA-256|
|---|---|---|
|XNU 8796.121.2|[c54f35ca](https://codeload.github.com/apple-oss-distributions/xnu/tar.gz/c54f35ca767986246321eb901baf8f5ff7923f6a)|9d6462188686400a396f4e4eeffb0560a2115a0b58fc4315ea1a097155e5804c|
|libdispatch 1415.120.2|[dd908a55](https://codeload.github.com/apple-oss-distributions/libdispatch/tar.gz/dd908a5584b26fb010182bf7be8826037583631d)|d04fa833b593601c393af9b2c5e1540ec19df88ccbc4b6c6769b466f07f3f3f5|
|AvailabilityVersions 118|[9c9db0ad](https://codeload.github.com/apple-oss-distributions/AvailabilityVersions/tar.gz/9c9db0ade2de0c4bfb4f75525ea3e43be774d8a8)|5dc2226f94a15245c1e2a6cddf2f3287149e5f870a13b7f11830998ab109d503|

测试环境：Linux x86-64、GNU Make 4.4.1、Perl 5.40.1、Python 3.13、Debian Clang 19.1.7 和 unifdef 2.12。工具散列限定在 replay.py 中。设置五个参数为可信来源的绝对路径，保持路径内无空格，并在独立的普通用户目录内执行。不要指向任何私人 SDK 或工作树。可用 TMPDIR 选择临时文件所在的父目录，不要放在任一输入源码树内。

```sh
set -eu
umask 077
sha256sum -c SHA256SUMS
rc=0
python3 -I -B replay.py "$XNU" "$DISPATCH" "$AV" "$CLANG" "$UNIFDEF" > trial.json || rc=$?
test "$rc" = 3
cmp observed.json trial.json
```

返回值 3 专指复现既有的缺头阻塞；返回值及 JSON 均应核对。重放脚本从原始源码重建所有投影和工具输入，不需要此前的临时目录。plan.json 中每个相对路径对应 [加入轮次、Apple 相对源文件、源文件散列、Make 分组、投影散列]，并分别列出三组 unifdef 参数。只分发自写脚本、说明和元数据，不分发 Apple 源码、生成头、SDK、原始日志或二进制。

## 依据

- [Apple macOS 13.4 发布清单](https://github.com/apple-oss-distributions/distribution-macOS/commit/eb3735b9e926c787ebeb4c66d4831635b0188675)，对应公开源码同批次；不等于与 iPhoneOS SDK 的版本匹配证明。
- [libdispatch 内核目标配置](https://github.com/apple-oss-distributions/libdispatch/blob/dd908a5584b26fb010182bf7be8826037583631d/xcodeconfig/libfirehose_kernel.xcconfig#L21-L34) 和 [入口源码](https://github.com/apple-oss-distributions/libdispatch/blob/dd908a5584b26fb010182bf7be8826037583631d/src/firehose/firehose_buffer.c#L81-L101)。
- [XNU 叶级输出规则](https://github.com/apple-oss-distributions/xnu/blob/c54f35ca767986246321eb901baf8f5ff7923f6a/makedefs/MakeInc.rule#L63-L89)、[平台处理规则](https://github.com/apple-oss-distributions/xnu/blob/c54f35ca767986246321eb901baf8f5ff7923f6a/makedefs/MakeInc.def#L1047-L1068) 和 [缺头所在源文件](https://github.com/apple-oss-distributions/xnu/blob/c54f35ca767986246321eb901baf8f5ff7923f6a/osfmk/kern/debug.h#L42-L44)。
- [Clang 官方依赖命令说明](https://clang.llvm.org/docs/ClangCommandLineReference.html#dependency-file-generation)。

