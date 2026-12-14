# Wi-Fi v14：QCOM 子树离线构建校验

独立于旧版 kbuild49/check49.py，本版验证启用及关闭 MPSS 观察补丁时的 QCOM 子树与部分依赖链接。v14-match.json 是两个公开无 su 样本的输入摘要与相关选项，不含镜像或完整配置。辅助脚本、工具锁和补丁已在相邻目录保存，不重复提交。

从本目录运行，使用已核对的固定本地输入。脚本要求 Linux x86-64、Python 3.10+、GNU Make/Tar、Git 及固定版本的源码、配置、工具链和 host 输入；详见 check49.py、../kbuild49/。输出放在仓库外的新目录。

```sh
work=$(mktemp -d)
cp check49.py contrast.py tree14.py v14-match.json "$work/"
cp ../kbuild49/audit49.py ../kbuild49/toolchain.json ../0001-dipper-mpss-passive.patch "$work/"
cd "$work" || exit 1
python3 -IB check49.py --source "$DIPPER_TAR" --tools "$TOOLS" --bc "$BC" --trim "$TRIM_ZIP" --host "$HOST_DIR" --record "$work/result.json"
```

只运行本地构建验证，不会访问手机，不能据此推断联网或正式整核链接成功。原始 result.json 及可选历史比较用的 contrast.json 未随源码发布；不要在缺少这些对应文件时使用历史对照模式。
