#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 immortalwrt 源码树注入 CMCC XR30 eMMC（算力版）设备定义。

上游 immortalwrt 没有 cmcc_xr30-emmc 这个机型；这里把设备块追加到
target/linux/mediatek/image/filogic.mk（幂等：已存在就跳过）。
DTS 由 workflow 单独拷进 target/linux/mediatek/dts/。

用法: python3 patch_device_emmc.py <openwrt 源码目录>
"""
import io
import os
import sys

BLOCK = """
define Device/cmcc_xr30-emmc
  DEVICE_VENDOR := CMCC
  DEVICE_MODEL := XR30 (eMMC version)
  DEVICE_DTS := mt7981b-cmcc-xr30-emmc
  DEVICE_DTS_DIR := ../dts
  DEVICE_PACKAGES := f2fsck mkf2fs
  KERNEL := kernel-bin | lzma | fit lzma $$(KDIR)/image-$$(firstword $$(DEVICE_DTS)).dtb
  KERNEL_INITRAMFS := kernel-bin | lzma | \\
\tfit lzma $$(KDIR)/image-$$(firstword $$(DEVICE_DTS)).dtb with-initrd | pad-to 64k
  IMAGE/sysupgrade.bin := sysupgrade-tar | append-metadata
endef
TARGET_DEVICES += cmcc_xr30-emmc
"""


def main():
    if len(sys.argv) < 2:
        print("用法: patch_device_emmc.py <openwrt 源码目录>")
        return 2
    src = sys.argv[1]
    mk = os.path.join(src, "target/linux/mediatek/image/filogic.mk")
    if not os.path.isfile(mk):
        print("找不到 %s" % mk)
        return 3
    txt = io.open(mk, encoding="utf-8").read()
    if "Device/cmcc_xr30-emmc" in txt:
        print("已经存在 cmcc_xr30-emmc 设备块，跳过")
    else:
        txt = txt.rstrip("\n") + "\n" + BLOCK
        io.open(mk, "w", encoding="utf-8", newline="\n").write(txt)
        print("已追加 cmcc_xr30-emmc 设备块")
    # 回读确认
    txt2 = io.open(mk, encoding="utf-8").read()
    for key in ("Device/cmcc_xr30-emmc", "TARGET_DEVICES += cmcc_xr30-emmc",
                "IMAGE/sysupgrade.bin := sysupgrade-tar"):
        assert key in txt2, "缺 %s" % key
    print("回读校验通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
