# Dipper · Linux 4.9 host-only diagnostics

这里保存的是 Linux 宿主诊断实验，不是 FKI v5 实现，也不提供可启动的 XNU、固件或手机镜像。测试使用合成数据，未给宿主增加公开接口。各版目录独立保留，以便原始校验清单、相对导入和回退对照仍然有效。相同内容由 Git 复用。

| 目录 | 覆盖范围 | 离线复核的历史摘要 |
| --- | --- | --- |
| [J50](J50/README.zh-CN.md) | 宿主线程独占、合成资源借还和撤销 | 18 次 Linux 虚拟机记录，36 借、36 还 |
| [J51](J51/README.zh-CN.md) | 同一控制台会话期间的资源生命周期 | 22 次记录，34 次归还时同代通道仍开放 |
| [E50](E50/README.md) | 控制台通知合并、代次隔离和空唤醒 | 14 次记录；E48 基线单列，不重复统计 |

## 不需要内核树或手机的复核

从本目录运行，要求 Python 3。下列命令只复核随附的摘要及源文件，不启动虚拟机。

```sh
(cd J50 && sha256sum -c SHA256SUMS && python3 -B review.py)
(cd J51 && sha256sum -c SHA256SUMS && python3 -B review51.py)
(cd E50 && sha256sum -c SHA256SUMS && python3 -B check50.py)
(cd E50/e48 && sha256sum -c SHA256SUMS && python3 -B checke.py)
```

还可在 LP64 Linux 上单独执行合成数据所有权测试：

```sh
out=$(mktemp -d) && cc -std=c11 -O2 -Wall -Wextra -Werror -pthread J51/b49_orig.c -o "$out/b49" && "$out/b49"
```

完整的历史虚拟机重放另需与各版输入清单匹配的 C30S 构建树、内存盘和交叉工具链。上面的离线复核不包含这些输入，也不能替代实机验证。

各文件保留原始授权声明。内存队列片段 `g47-io.inc` 与 `c47-value.inc` 来自同一项目 GPL-2.0-only 的 `chan49.c`，来源约束见 [E48 记录](E50/e48/README.md) 和 [校验脚本](E50/e48/source48.py)。原始源码包 SHA-256 如下，本目录只保存展开后的文本：

```text
d1361da2f30f3cbeff3f84cbb2c26c601035c714c1cc1c175d9849daa3ec58f5  Mi8-FKI49-J50-Linux-owner-composition-source.zip
92202988548bd83007795ede7f859d4734e5bbb47f5d03c4965b046120e660f9  Mi8-FKI49-J51-same-session-lifetime-source.zip
a65162bd3b1c27cc2401176b37d1993e4d7c27bbe150b6fcf07f1f2db7206657  Mi8-FKI49-E50-console-ordering-source.zip
```
