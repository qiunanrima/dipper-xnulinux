# C34K：只读显示状态观察器

用于小米 8 的 Linux 用户态诊断。调用方传入预先选定并已打开的可信 DSI 目录文件描述符；读取器先顺序再反序检查 status、enabled、dpms，只报告两次读数是否吻合。不写设备，不切换显示模式；即使读数一致也不能证明实际亮屏、渲染、XNU 启动或 Android 可恢复。

## 离线验证

在本目录执行。测试使用临时普通文件，不连接手机。完整测试需要 GCC、GNU Binutils、AArch64 GNU 交叉工具链（含静态 libc）、qemu-aarch64 及 Python 3。

```sh
python3 -IB interpret34.py --test
OUT="$(mktemp -d)/test" bash test34.sh
```

同目录的 routes34.py 仅用于复核指定的公开内核源归档、C33D 本地构建和测试结果，运行参数见 --help。audit34.py 需要原版本的 evidence34.json；本源码树不附带原始运行记录。不要以空白记录替代实际校验。
