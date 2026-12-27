# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline checks for the published rework source tree. No device required."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def hosts(work):
    # Exercise both storage providers before an APFS image has been built.
    (work / "GaokunImages.h").write_text(
        "#pragma once\nnamespace GkImages { constexpr uint64_t storeSectors = (36ULL << 30) / 512;\n"
        "constexpr uint8_t storeGuid[16]={1}, storeId[16]={2}; }\n"
    )
    flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
             "-fno-sanitize-recover=all", "-I", ROOT / "board/gaokun3/native"]
    sp.run(["clang", "-std=c11", *flags, "-I", ROOT / "efi/usb",
            ROOT / "tests/gaokun_usb_efi_host.c", "-o", work / "usb_efi"], check=True)
    sp.run([work / "usb_efi"], check=True)
    for name in ("gaokun_isa_emu_host", "gaokun_trackpad_host", "gaokun_usb_store_host", "gaokun_usb_media_host",
                 "dcvs_host", "gaokun_dcvs_host", "gaokun_scan_fence_host", "gaokun_bt_uart_host",
                 "gaokun_wifi_msi_host", "gaokun_wc_frame_host", "gaokun_nvme_probe_host", "slbounce_host"):
        c = name == "slbounce_host"
        source = ROOT / "tests" / (name + (".c" if c else ".cpp"))
        compiler = ["clang", "-std=c11"] if c else ["clang++", "-std=c++17"]
        fixture = ["-I", work] if name in ("gaokun_nvme_probe_host", "gaokun_usb_media_host") else []
        sp.run([*compiler, *flags, *fixture, source, "-o", work/name], check=True)
        sp.run([work/name], check=True)
        print("PASS", name, flush=True)


if __name__ == "__main__":
    sp.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", ROOT / "tests"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        hosts(Path(tmp))
