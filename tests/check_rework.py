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
    (work / "hx-algo.h").write_text(
        "#pragma once\n#include <stdbool.h>\n#include <stdint.h>\n#include <string.h>\n"
        "#define HX_PIXELS 2400\n#define HIMAX_MAX_TOUCH 10\n"
        "typedef uint8_t u8; typedef uint16_t u16; typedef int16_t s16; typedef int32_t s32;\n"
        "struct input_mt_pos { s16 x, y; };\n"
        "struct hx_track { bool active, palm; u8 debounce, age; s32 x, y; };\n"
        "struct hx_algo { s32 filter_rate_hz; bool fw_finger, touch_active;\n"
        "  u8 zone_count, touch_start_frames, track_start_debounce; struct hx_track tracks[HIMAX_MAX_TOUCH]; };\n"
        "static inline s32 clamp_val(s32 v, s32 lo, s32 hi) { return v < lo ? lo : v > hi ? hi : v; }\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void hx_algo_init_defaults(struct hx_algo *);\n"
        "void hx_preprocess_frame(struct hx_algo *, const u16 *);\n"
        "void hx_detect_macro_zones(struct hx_algo *);\n"
        "void hx_reject_palms(struct hx_algo *);\n"
        "void hx_hand_update(struct hx_algo *);\n"
        "void hx_detect_peaks(struct hx_algo *);\n"
        "void hx_hand_filter(struct hx_algo *);\n"
        "void hx_expand_and_resolve(struct hx_algo *, struct input_mt_pos *, int *);\n"
        "void hx_track_contacts(struct hx_algo *, struct input_mt_pos *, int);\n"
        "int hx_count_stable_tracks(struct hx_algo *);\n"
        "void hx_track_report_pos(const struct hx_algo *, const struct hx_track *, s32 *, s32 *);\n"
        "#ifdef __cplusplus\n}\n#endif\n"
    )
    flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
             "-fno-sanitize-recover=all", "-I", ROOT / "board/gaokun3/native"]
    sp.run(["clang", "-std=c11", *flags, "-I", ROOT / "efi/usb",
            ROOT / "tests/gaokun_usb_efi_host.c", "-o", work / "usb_efi"], check=True)
    sp.run([work / "usb_efi"], check=True)
    sp.run(["clang", "-std=c11", "-c", *flags, "-I", work,
            ROOT / "board/gaokun3/native/Himax/HimaxFrame.c", "-o", work / "HimaxFrame.o"], check=True)
    sp.run(["clang++", "-std=c++17", *flags, "-I", work,
            ROOT / "tests/gaokun_touch_latency_host.cpp", work / "HimaxFrame.o",
            "-o", work / "gaokun_touch_latency_host"], check=True)
    sp.run([work / "gaokun_touch_latency_host"], check=True)
    print("PASS gaokun_touch_latency_host", flush=True)
    sp.run(["clang++", "-std=c++17", *flags, "-I", work,
            ROOT / "tests/touch_spi_host.cpp", work / "HimaxFrame.o",
            "-o", work / "touch_spi_host"], check=True)
    sp.run([work / "touch_spi_host"], check=True)
    print("PASS touch_spi_host", flush=True)
    for name in ("gaokun_isa_emu_host", "gaokun_trackpad_host", "gaokun_usb_store_host", "gaokun_usb_media_host",
                 "dcvs_host", "gaokun_dcvs_host", "gaokun_gpu_perf_stats_host", "gaokun_gpu_appusage_host", "gaokun_gpu_ifpc_host", "gaokun_scan_fence_host", "gaokun_present_proof_host", "gaokun_perproc_pace_host",
                 "gaokun_wifi_msi_host", "gaokun_wc_frame_host", "gaokun_ro_cache_skip_host", "gaokun_vm_fastpath_host", "gaokun_presenter_publish_host", "gaokun_alias_isolation_host", "gaokun_lid_standby_host", "gaokun_ec_bus_host", "gaokun_ec_smart_charge_host", "gaokun_epss_host", "gaokun_nvme_probe_host", "gaokun_nvme_smart_host", "slbounce_host", "gaokun_apple_smc_host", "gaokun_pm_policy_host", "gaokun_thermal_map_host", "gaokun_dpu_pcc_host", "gaokun_hid_sensors_host", "gaokun_ipcc_host", "gaokun_slpi_codec_host", "gaokun_touch_irq_host", "gaokun_slpi_als_host", "gaokun_parallel_host", "gaokun_display_report_host"):
        c = name == "slbounce_host"
        source = ROOT / "tests" / (name + (".c" if c else ".cpp"))
        compiler = ["clang", "-std=c11"] if c else ["clang++", "-std=c++17"]
        fixture = ["-I", work] if name in ("gaokun_nvme_probe_host", "gaokun_nvme_smart_host", "gaokun_usb_media_host") else (
            ["-I", ROOT / "gpu/native"] if name == "gaokun_gpu_appusage_host" else []
        )
        sp.run([*compiler, *flags, *fixture, source, "-o", work/name], check=True)
        sp.run([work/name], check=True)
        print("PASS", name, flush=True)


if __name__ == "__main__":
    sp.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", ROOT / "tests"], check=True)
    sp.run([sys.executable, "-B", ROOT / "tests/usb_c_recovery.py"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        hosts(Path(tmp))
