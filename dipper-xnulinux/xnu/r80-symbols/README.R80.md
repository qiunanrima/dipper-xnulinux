# R80 · Linux 侧真实 AFK 消费者 xnu_main.c 编译，并非完整 XNU

**结论：单一 ARM64 可重定位对象编译成功，不是可装载模块、内核或启动镜像。** 原始 AFK 参考跨版本，不能由编译成功推断目标 Apple 8796、Dipper 或任何 FKI 接口已可用。无链接、装载、执行、修改版本检查、保护或授权。样本只保存源码复核工具和脱敏事实，不包含任何二进制、私有路径、SDK、密钥、随机字节、可启动材料或第三方源码。

## 验证依据

- AFK 代码：[固定原文件](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/xnu-ko/xnu_main.c)，未作任何源文件或头文件修改。原 8 份输入按 Git 树索引逐一核验，其中六个项目头。相较 R79 两次失败，本次同一工具链、4K 配置、315 个文件规范化依赖摘要均相同。文件名保留本地采集时的 r79-component 前缀。
- 模式：采用 C33D 4.9.337/Clang 19.1.7 内建编译记录，不使用 -DMODULE。按组件实际身份设置 KBUILD_BASENAME、KBUILD_MODNAME，独立输出依赖及单个临时对象。语言 GNU11 依据 [Linux v7 主线 Kbuild](https://github.com/torvalds/linux/blob/v7.0/Makefile#L544-L550) 和 [AFK 参考构建说明](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/README.md#L103-L115)，不是宣称该参考主机与本机一致。与严格 GNU11 唯一区别：仅这一翻译单元增加 [组件 Makefile 第 5 行](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/xnu-ko/Makefile#L5) 原有的 -Wno-declaration-after-statement；-Werror 仍在，未关闭其他诊断。保留前轮的纯显示上限 512。未应用 Makefile 其他可选参数、未运行它，非原模组配方。
- 编译器返回 0，零诊断。ELF64 little-endian ET_REL AArch64，SHA256 e46507e3e858bbcb03cdeacd7b4a4f463ca7145b2a01813cbdc4bb13a9c27aa9。解析节表、符号表、RELA 和调用编码，验证 .initcall6.init 唯一的 ABS64 重定位指向真实 .init.text 的 xnu_init 函数。其函数区间有且仅有一个指向 fki_random_wait 的 CALL26，检查是 BL 且 addend 为 0。BL 个数是静态调用点，不是运行次数、先后顺序或达成运行条件。未保留临时对象，未链接。
- 104 个唯一未定义名字，弱未定义 0；80 个 fki_*，24 个其他（内核工具函数及其他翻译单元等）。imports80.tsv 列全 80 项，含声明行号、C33D 诊断同名与否、生产目标未链接及初始化函数内的直接 BL 个数。表中 0 不是不可达判据，调用可能在其他函数，或经优化、跳转和函数指针。头文件有 84 个声明名，未由本对象引用的是 fki_cpu_id、fki_net_pending、fki_phys_peek、fki_region_alloc。不能将单个对象的引用集合当成完整产品依赖。
- 对照 C33D 真实 drivers/dipper_fki49/{fki49_builtin.o,built-in.o} 两个对象的全局定义：17 项仅同名，63 项在这两个诊断对象中无定义；这些都不是正式目标完成数。对象代表 Kconfig 的诊断子集，不代表生产内核。fki_version 仍返回 -EOPNOTSUPP，caps 仍是 0。如调用原 [初始化检查](https://github.com/AFK-surf/xnulinux/blob/86cd8e53fa486995955ea5b564d11f0d4c0f7ff5/xnu-ko/xnu_main.c#L2579-L2599)，版本不符将先返回 -22，不会运行到等待。
- 上游构建原本为 obj-m，源文件有独立许可证标记；此处仅做离线兼容实验，不给出生产合入或再分发授权判断。

## 复现

需提供 R79 同版 AFK 递归树 JSON、原版 C33D 输出树（含原源树引用和 .cmd）、B57 参考包、同提交 AFK 原结构和原工具链；使用单独的空白私有目录。脚本不访问网络。SHA256SUMS 验证本包，第二条命令在本地原输入重新编译；成功以 JSON 中 rc=0、object=true 和 audit 为准。若离线对象审计意外抛错，脚本为复核留存一个私有不可装载 .o 文件，不应作为交付上传。本次无该文件。最后三行可以单独运行以只复核现有结果与板侧两个诊断对象，不会重新编译。

```sh
sha256sum -c SHA256SUMS
python3 -IB r79-component.py "$AFK_TREE_JSON" "$C33D_O" "$B57_ZIP" "$AFK_ROOT" > replay.json
python3 -IB r80-map.py r79-component-result.json "$C33D_O" "$AFK_ROOT" > checked.tsv
cmp checked.tsv imports80.tsv
wc -l checked.tsv
```

R79 两次失败的原始脱敏结果同时附于本包，含首次 GNU89 达默认报错上限前 19 条带行列诊断，以及第二次 GNU11 完整 39 条风格诊断。两次失败编译复现脚本在 R79 独立包，SHA256 04a4cd586fade5c3e7036b9aa1d6f776cd07f4ab4c582e5fd29ba30fcaf342ce。
