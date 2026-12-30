#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline unit and ASan/UBSan kernel-logic tests for on-demand Dynamic Island."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/_lib"))
sys.path.insert(0, str(ROOT / "tools"))

import dynamic_island as di  # noqa: E402
import esp_export  # noqa: E402

PATCH = ROOT / "board/gaokun3/patches/xnu/dynamic-island-overlay.patch"
DEVICE = ROOT / "tools/_lib/device.py"
TRUST_APPEND = ROOT / ".build/src/UniXNU/scripts/trust-append-module.py"
XNU_FEED_ROOT_CANDIDATES = (
    ROOT / ".build/gaokun3/feeds/xnu-3199e8bc",
    ROOT.parents[1] / "gaokun3-macos/.build/gaokun3/feeds/xnu-3199e8bc",
)
XNU_PATCHLIST_CANDIDATES = (
    ROOT / ".build/gaokun3/gaokun3/macos-27.3-26C62/gaokun3_macos/xnu-patches.list",
    ROOT.parents[1] / "gaokun3-macos/.build/gaokun3/gaokun3/macos-27.3-26C62/gaokun3_macos/xnu-patches.list",
)


def _make_synthetic_arm64e(size: int = 0x5A0000, *, subtype: int = 2, patched: bool = False) -> bytearray:
    buf = bytearray(size)
    # 64-bit little-endian Mach-O header (MH_EXECUTE, arm64e, 0 load commands)
    struct.pack_into("<6I", buf, 0, di.MH_MAGIC_64, di.CPU_TYPE_ARM64, 0x80000000 | subtype, 2, 0, 0)
    for site in di.PATCH_SITES:
        if site.offset + 4 <= size:
            word = site.patched if patched else site.original
            struct.pack_into("<I", buf, site.offset, word)
    return buf


def _make_fat32(slices: list[tuple[int, int, bytes]]) -> bytes:
    align = 14
    page = 1 << align
    cursor = page
    entries = []
    chunks = []
    for cputype, cpusubtype, payload in slices:
        entries.append((cputype, cpusubtype, cursor, len(payload), align))
        chunks.append((cursor, payload))
        cursor = (cursor + len(payload) + page - 1) & ~(page - 1)
    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, di.FAT_MAGIC, len(entries))
    for i, ent in enumerate(entries):
        struct.pack_into(">IIIII", out, 8 + i * 20, *ent)
    for off, payload in chunks:
        out[off : off + len(payload)] = payload
    return bytes(out)


def _make_fat64(slices: list[tuple[int, int, bytes]]) -> bytes:
    align = 14
    page = 1 << align
    cursor = page
    entries = []
    chunks = []
    for cputype, cpusubtype, payload in slices:
        entries.append((cputype, cpusubtype, cursor, len(payload), align, 0))
        chunks.append((cursor, payload))
        cursor = (cursor + len(payload) + page - 1) & ~(page - 1)
    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, di.FAT_MAGIC_64, len(entries))
    for i, ent in enumerate(entries):
        struct.pack_into(">IIQQII", out, 8 + i * 32, *ent)
    for off, payload in chunks:
        out[off : off + len(payload)] = payload
    return bytes(out)


def _make_minimal_trustcache(modules: list[bytes]) -> bytes:
    cursor = 4 * (len(modules) + 1)
    offsets = []
    for m in modules:
        offsets.append(cursor)
        cursor += len(m)
    return struct.pack(f"<{len(modules) + 1}I", len(modules), *offsets) + b"".join(modules)


def _extract_added_c_from_patch() -> str:
    """Extract the exact C function/sysctl definitions from dynamic-island-overlay.patch."""
    lines = PATCH.read_text().splitlines()
    blocks: list[str] = []
    collecting = False
    for line in lines:
        if line.startswith("+enum gaokun_di_rollback_state"):
            collecting = True
        if collecting:
            if line.startswith("+"):
                blocks.append(line[1:])
            elif line.startswith(" static int") or line.startswith("@@"):
                collecting = False
    code = "\n".join(blocks) + "\n"
    assert "gaokun_dynamic_island_prepare" in code
    assert "gaokun_di_verify_stock" in code
    assert "gaokun_di_unmount" in code
    assert "gaokun_di_launch_constraint_match" not in code
    return code


class TestDynamicIslandPatcher(unittest.TestCase):
    def test_extract_and_patch_fat32_fat64_and_thin(self):
        arm64e = bytes(_make_synthetic_arm64e(subtype=2))
        arm64e_x1 = bytes(_make_synthetic_arm64e(subtype=12))

        for label, blob in (
            ("thin", arm64e),
            ("fat32", _make_fat32([(di.CPU_TYPE_ARM64, 0x80000002, arm64e), (di.CPU_TYPE_ARM64, 0x8000000C, arm64e_x1)])),
            ("fat64", _make_fat64([(di.CPU_TYPE_ARM64, 0x8000000C, arm64e_x1), (di.CPU_TYPE_ARM64, 0x80000002, arm64e)])),
        ):
            with self.subTest(container=label):
                extracted, kind = di.extract_arm64e_slice(blob)
                self.assertEqual(kind, label)
                self.assertEqual(extracted, arm64e)

                patched = di.patch_arm64e_binary(extracted)
                self.assertEqual(len(patched), len(arm64e))
                di.verify_patched_instructions(patched)

                # Only bytes within the exact 97 patch sites changed.
                changed_offsets = [i for i, (a, b) in enumerate(zip(arm64e, patched)) if a != b]
                expected_ranges = {off + k for s in di.PATCH_SITES for off in (s.offset,) for k in range(4)}
                self.assertTrue(set(changed_offsets) <= expected_ranges)
                self.assertGreaterEqual(len(changed_offsets), len(di.PATCH_SITES))

                # Re-patching an already-patched binary must fail cleanly.
                with self.assertRaisesRegex(ValueError, "already patched"):
                    di.patch_arm64e_binary(patched)

    def test_v6_patch_table_invariants(self):
        self.assertEqual(di.PATCH_VERSION, 6)
        self.assertEqual(len(di.PATCH_SITES), 97)
        offsets = [s.offset for s in di.PATCH_SITES]
        self.assertEqual(len(offsets), len(set(offsets)))
        self.assertEqual(offsets, sorted(offsets))
        for s in di.PATCH_SITES:
            self.assertEqual(s.offset % 4, 0)
            self.assertNotEqual(s.original, s.patched)

        # Superseded v1/v2/v3/v4/v5 sites must remain absent.
        by_offset = {s.offset: s for s in di.PATCH_SITES}
        for obsolete_off in (0x13A644, 0x13A650, 0x13A65C, 0x13A668, 0x1FAB54, 0x1FAB5C, 0x200ACC, 0x3234AC, 0x41FAB0):
            self.assertNotIn(obsolete_off, by_offset)

        # All 14 v6 groups must be present with exact site counts (sum == 97).
        group_counts: dict[str, int] = {}
        for s in di.PATCH_SITES:
            grp = s.description.split(":", 1)[0]
            group_counts[grp] = group_counts.get(grp, 0) + 1
        self.assertEqual(
            group_counts,
            {
                "A": 1, "B": 9, "C1": 13, "C2": 6, "C3": 1, "D": 11,
                "E": 7, "F": 17, "G": 6, "H": 4, "I": 1, "J": 1, "K": 2, "L": 18,
            },
        )
        # Spot-check v6 updates:
        # - Group C2 (width <= 16.0 -> inertFrame; active > 16.0 -> primaryRect)
        self.assertEqual(by_offset[0x1DB8F8].patched, 0x1E661002)  # fmov d2, #16.0
        self.assertEqual(by_offset[0x1DB8FC].patched, 0x1E622020)  # fcmp d1, d2
        self.assertEqual(by_offset[0x1DB900].patched, 0x5400004C)  # b.gt 0x1001db908
        self.assertEqual(by_offset[0x1DB904].patched, 0xAD7903A1)  # ldp q1, q0, [x29, #-0xe0]
        self.assertEqual(by_offset[0x1DB908].patched, 0xAD3807A0)  # stp q0, q1, [x29, #-0x100]
        self.assertEqual(by_offset[0x1DB90C].patched, 0xD503201F)  # nop
        # - Group D (tag==0xfe or width <= 16.0 or NaN -> Optional.none 0xff; active > 16.0 -> .fixed)
        self.assertEqual(by_offset[0x41FA58].patched, 0x540002E0)  # b.eq 0x10041fab4
        self.assertEqual(by_offset[0x41FA5C].patched, 0x1E661002)  # fmov d2, #16.0
        self.assertEqual(by_offset[0x41FA60].patched, 0x1E622020)  # fcmp d1, d2
        self.assertEqual(by_offset[0x41FA64].patched, 0x5400028D)  # b.le 0x10041fab4
        self.assertEqual(by_offset[0x41FA68].patched, 0x1400000F)  # b 0x10041faa4
        # - Group L1..L6 (all 6 Compact/Minimal FromInert/ToInert non-singular a=0.125 affines)
        for off_fmov, off_imm, off_store, exp_store in (
            (0x12A75C, 0x12A760, 0x12A76C, 0x3D82B264),
            (0x12A994, 0x12A998, 0x12A99C, 0x3D82B264),
            (0x12D7DC, 0x12D7E0, 0x12D7EC, 0xAD190664),
            (0x12DB2C, 0x12DB30, 0x12DB38, 0x3D825A64),
            (0x13BC6C, 0x13BC70, 0x13BC7C, 0x3D829264),
            (0x13E674, 0x13E678, 0x13E684, 0xAD148664),
        ):
            self.assertEqual(by_offset[off_fmov].patched, 0x1E604002)  # fmov d2, d0
            self.assertEqual(by_offset[off_imm].patched, 0x1E681004)   # fmov d4, #0.125
            self.assertEqual(by_offset[off_store].patched, exp_store)
        # - Preserved v5 key updates: Group I/J/F/B/K/G/H
        self.assertEqual(by_offset[0x09FBCC].patched, 0xD503201F)  # nop (.direct fast path)
        self.assertEqual(by_offset[0x1FBB84].patched, 0xD503201F)  # nop (skip 57.8x33 rect)
        self.assertEqual(by_offset[0x1B8BEC].patched, 0xF9003677)  # str x23, [x19, #0x68]
        self.assertEqual(by_offset[0x1B8BF0].patched, 0xF9002E79)  # str x25, [x19, #0x58]
        self.assertEqual(by_offset[0x1B8BF4].patched, 0x1400000E)  # b 0x1001b8c2c
        self.assertEqual(by_offset[0x1B8BF8].patched, 0x391246FA)  # strb w26, [x23, #0x491]
        self.assertEqual(by_offset[0x1B8BFC].patched, 0xFD400780)  # ldr d0, [x28, #0x8]
        self.assertEqual(by_offset[0x1B8C00].patched, 0x1E661001)  # fmov d1, #16.0
        self.assertEqual(by_offset[0x1B8C04].patched, 0x1E612000)  # fcmp d0, d1
        self.assertEqual(by_offset[0x1B8D14].patched, 0x17FFFFB9)  # b 0x1001b8bf8
        self.assertEqual(by_offset[0x1FAB08].patched, 0x1E621008)  # fmov d8, #4.0
        self.assertEqual(by_offset[0x1FAB18].patched, 0x1E621004)  # fmov d4, #4.0
        self.assertEqual(by_offset[0x1FAB1C].patched, 0x4EE4D400)  # fsub.2d v0, v0, v4
        self.assertEqual(by_offset[0x1FAB20].patched, 0x14000009)  # b 0x1001fab44
        self.assertEqual(by_offset[0x1FAB4C].patched, 0x6F01F403)  # fmov.2d v3, #8.0
        self.assertEqual(by_offset[0x1FAB50].patched, 0xAD000263)  # stp q3, q0, [x19]
        self.assertEqual(by_offset[0x1FAB60].patched, 0xD503201F)  # nop (keep q3=(8,8))
        self.assertEqual(by_offset[0x1FAB64].patched, 0xAD020A63)  # stp q3, q2, [x19, #0x40]
        self.assertEqual(by_offset[0x591C94].patched, 0x6F00E403)  # movi.2d v3, #0
        self.assertEqual(by_offset[0x591C98].patched, 0x1E6E1003)  # fmov d3, #1.0
        self.assertEqual(by_offset[0x005E78].patched, 0x14000012)  # b 0x100005ec0
        self.assertEqual(by_offset[0x005F34].patched, 0x14000012)  # b 0x100005f7c
        self.assertEqual(by_offset[0x1B8F10].patched, 0xD503201F)  # nop (skip gainMapView updater)
        self.assertEqual(by_offset[0x200ABC].patched, 0x1E681002)  # fmov d2, #0.125
        self.assertEqual(by_offset[0x200AC0].patched, 0x1E626908)  # fmaxnm d8, d8, d2
        self.assertEqual(by_offset[0x202FB8].patched, 0x52800000)  # mov w0, #0 (supportsGainMap=false)
        self.assertEqual(by_offset[0x202FBC].patched, 0xD65F03C0)  # ret
        self.assertEqual(by_offset[0x26B39C].patched, 0x1E6E1000)  # fmov d0, #1.0 (max headroom)
        self.assertEqual(di.MIN_ARM64E_OFFSET, 0x591C9C)

    def test_stock_26c62_menubaragent_roundtrip_if_present(self):
        sys_exe = Path(di.SYSTEM_APP_PATH) / di.EXECUTABLE_REL
        if not sys_exe.is_file():
            self.skipTest("local MenuBarAgent.app not present")
        arm64e, kind = di.extract_arm64e_slice(sys_exe.read_bytes())
        if len(arm64e) != 8095072:
            self.skipTest("host MenuBarAgent arm64e slice is not macOS 27.3 26C62")
        self.assertIn(kind, ("fat32", "fat64", "thin"))
        patched = di.patch_arm64e_binary(arm64e)
        self.assertEqual(len(patched), len(arm64e))
        di.verify_patched_instructions(patched)
        changed = [i for i, (a, b) in enumerate(zip(arm64e, patched)) if a != b]
        expected_ranges = {s.offset + k for s in di.PATCH_SITES for k in range(4)}
        self.assertTrue(set(changed) <= expected_ranges)
        with self.assertRaisesRegex(ValueError, "already patched"):
            di.patch_arm64e_binary(patched)

    def test_rejects_arm64e_x1_only_or_opcode_mismatch(self):
        x1_only = bytes(_make_synthetic_arm64e(subtype=12))
        with self.assertRaisesRegex(ValueError, "expected arm64e"):
            di.extract_arm64e_slice(x1_only)
        with self.assertRaisesRegex(ValueError, "expected exactly 1 arm64e slice"):
            di.extract_arm64e_slice(_make_fat32([(di.CPU_TYPE_ARM64, 0x8000000C, x1_only)]))

        bad = _make_synthetic_arm64e(subtype=2)
        struct.pack_into("<I", bad, di.PATCH_SITES[0].offset, 0xD503201F)  # NOP
        with self.assertRaisesRegex(ValueError, "opcode mismatch"):
            di.patch_arm64e_binary(bytes(bad))

        # Partially patched input (e.g. v5 binary with 0x1DB8F8=0xAD3807A0, 0x41FA5C=0x1E602028) must fail as opcode mismatch.
        partial = _make_synthetic_arm64e(subtype=2)
        struct.pack_into("<I", partial, 0x1B7BFC, 0x14000072)
        struct.pack_into("<I", partial, 0x1DB8F8, 0xAD3807A0)
        struct.pack_into("<I", partial, 0x41FA5C, 0x1E602028)
        with self.assertRaisesRegex(ValueError, "opcode mismatch"):
            di.patch_arm64e_binary(bytes(partial))

        with self.assertRaisesRegex(ValueError, "too small"):
            di.patch_arm64e_binary(bytes(_make_synthetic_arm64e(size=0x420000)))

    def test_parse_codesign_superblob(self):
        macho = _make_synthetic_arm64e(size=0x20000)
        cd_payload = bytearray(64)
        struct.pack_into(">II", cd_payload, 0, di.CSMAGIC_CODEDIRECTORY, len(cd_payload))
        struct.pack_into(
            ">IIIIIIIBBBB",
            cd_payload,
            8,
            0x20400,  # version
            di.CS_ADHOC,
            44,  # hashOffset
            44,  # identOffset
            0,
            0,
            0x10000,
            32,  # hashSize
            di.CS_HASHTYPE_SHA256,
            0,  # platform
            di.ARM64E_PAGE_SHIFT,
        )
        ent_blob = struct.pack(">II", 0xFADE7171, 8)
        der_blob = struct.pack(">II", 0xFADE7172, 8)
        sb_header = 12 + 3 * 8
        off_cd = sb_header
        off_ent = off_cd + len(cd_payload)
        off_der = off_ent + len(ent_blob)
        sb_len = off_der + len(der_blob)
        sb = (
            struct.pack(">III", di.CSMAGIC_EMBEDDED_SIGNATURE, sb_len, 3)
            + struct.pack(">II", di.CSSLOT_CODEDIRECTORY, off_cd)
            + struct.pack(">II", di.CSSLOT_ENTITLEMENTS, off_ent)
            + struct.pack(">II", di.CSSLOT_DER_ENTITLEMENTS, off_der)
            + bytes(cd_payload)
            + ent_blob
            + der_blob
        )
        cs_off = len(macho) - len(sb)
        struct.pack_into("<6I", macho, 0, di.MH_MAGIC_64, di.CPU_TYPE_ARM64, 0x80000002, 2, 1, 16)
        struct.pack_into("<IIII", macho, 32, di.LC_CODE_SIGNATURE, 16, cs_off, len(sb))
        macho[cs_off : cs_off + len(sb)] = sb

        info = di.parse_codesign_superblob(bytes(macho))
        self.assertEqual(info["cdhash"], hashlib.sha256(cd_payload).hexdigest()[:40])
        self.assertEqual(info["page_shift"], 14)
        self.assertEqual(info["page_size"], 16384)
        self.assertTrue(info["has_entitlements"])
        self.assertTrue(info["has_der_entitlements"])
        self.assertEqual(info["flags"], di.CS_ADHOC)

    def test_build_bundle_manifest_v6(self):
        arm64e = bytes(_make_synthetic_arm64e(subtype=2))
        cd_payload = bytearray(64)
        struct.pack_into(">II", cd_payload, 0, di.CSMAGIC_CODEDIRECTORY, len(cd_payload))
        struct.pack_into(
            ">IIIIIIIBBBB",
            cd_payload,
            8,
            0x20400,
            di.CS_ADHOC,
            44,
            44,
            0,
            0,
            0x10000,
            32,
            di.CS_HASHTYPE_SHA256,
            0,
            di.ARM64E_PAGE_SHIFT,
        )
        ent_blob = struct.pack(">II", 0xFADE7171, 8)
        der_blob = struct.pack(">II", 0xFADE7172, 8)
        sb_hdr = 12 + 3 * 8
        off_cd = sb_hdr
        off_ent = off_cd + len(cd_payload)
        off_der = off_ent + len(ent_blob)
        sb_len = off_der + len(der_blob)
        sb = (
            struct.pack(">III", di.CSMAGIC_EMBEDDED_SIGNATURE, sb_len, 3)
            + struct.pack(">II", di.CSSLOT_CODEDIRECTORY, off_cd)
            + struct.pack(">II", di.CSSLOT_ENTITLEMENTS, off_ent)
            + struct.pack(">II", di.CSSLOT_DER_ENTITLEMENTS, off_der)
            + bytes(cd_payload)
            + ent_blob
            + der_blob
        )
        expected_cdhash = hashlib.sha256(cd_payload).hexdigest()[:40]
        ent_xml = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.private.test</key><true/></dict></plist>'

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_app = root / "src/MenuBarAgent.app"
            (src_app / "Contents/MacOS").mkdir(parents=True)
            (src_app / "Contents/_CodeSignature").mkdir(parents=True)
            (src_app / di.INFO_PLIST_REL).write_bytes(
                b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
                b'<key>CFBundleIdentifier</key><string>com.apple.MenuBarAgent</string>'
                b'</dict></plist>'
            )
            (src_app / di.EXECUTABLE_REL).write_bytes(arm64e)
            (src_app / di.CODE_RESOURCES_REL).write_bytes(b"<plist/>")
            out_dir = root / "out"

            def fake_run(cmd, check=True, **kwargs):
                if cmd[0] == "codesign" and "--force" in cmd:
                    dst_app = Path(cmd[-1])
                    dst_exe = dst_app / di.EXECUTABLE_REL
                    buf = bytearray(dst_exe.read_bytes())
                    cs_off = len(buf)
                    buf.extend(sb)
                    struct.pack_into("<6I", buf, 0, di.MH_MAGIC_64, di.CPU_TYPE_ARM64, 0x80000002, 2, 1, 16)
                    struct.pack_into("<IIII", buf, 32, di.LC_CODE_SIGNATURE, 16, cs_off, len(sb))
                    dst_exe.write_bytes(bytes(buf))
                return subprocess.CompletedProcess(cmd, 0)

            def fake_check_output(cmd, **kwargs):
                if "--entitlements" in cmd:
                    return ent_xml
                if "-dvvv" in cmd:
                    return (
                        f"Identifier={di.BUNDLE_ID}\n"
                        "Format=app bundle with Mach-O thin (arm64e)\n"
                        "Signature=adhoc\n"
                        f"CDHash={expected_cdhash}\n"
                    )
                raise AssertionError(f"unexpected check_output: {cmd}")

            with (
                mock.patch.object(di.sp, "run", side_effect=fake_run),
                mock.patch.object(di.sp, "check_output", side_effect=fake_check_output),
                mock.patch.object(di.shutil, "which", return_value=None),
            ):
                manifest = di.build_bundle(src_app, out_dir)

            self.assertEqual(manifest["patch_version"], 6)
            self.assertEqual(manifest["cdhash"], expected_cdhash)
            self.assertEqual(len(manifest["patch_sites"]), 97)
            manifest_offs = [int(s["offset"], 16) for s in manifest["patch_sites"]]
            self.assertEqual(manifest_offs, sorted(manifest_offs))
            saved = json.loads((out_dir / di.MANIFEST_NAME).read_text())
            self.assertEqual(saved["patch_version"], 6)
            self.assertEqual(len(saved["patch_sites"]), 97)

    def _make_fake_codesign_env(self, root: Path):
        arm64e = bytes(_make_synthetic_arm64e(subtype=2))
        cd_payload = bytearray(64)
        struct.pack_into(">II", cd_payload, 0, di.CSMAGIC_CODEDIRECTORY, len(cd_payload))
        struct.pack_into(
            ">IIIIIIIBBBB",
            cd_payload,
            8,
            0x20400,
            di.CS_ADHOC,
            44,
            44,
            0,
            0,
            0x10000,
            32,
            di.CS_HASHTYPE_SHA256,
            0,
            di.ARM64E_PAGE_SHIFT,
        )
        ent_blob = struct.pack(">II", 0xFADE7171, 8)
        der_blob = struct.pack(">II", 0xFADE7172, 8)
        sb_hdr = 12 + 3 * 8
        off_cd = sb_hdr
        off_ent = off_cd + len(cd_payload)
        off_der = off_ent + len(ent_blob)
        sb_len = off_der + len(der_blob)
        sb = (
            struct.pack(">III", di.CSMAGIC_EMBEDDED_SIGNATURE, sb_len, 3)
            + struct.pack(">II", di.CSSLOT_CODEDIRECTORY, off_cd)
            + struct.pack(">II", di.CSSLOT_ENTITLEMENTS, off_ent)
            + struct.pack(">II", di.CSSLOT_DER_ENTITLEMENTS, off_der)
            + bytes(cd_payload)
            + ent_blob
            + der_blob
        )
        expected_cdhash = hashlib.sha256(cd_payload).hexdigest()[:40]
        ent_xml = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.private.test</key><true/></dict></plist>'

        src_app = root / "src/MenuBarAgent.app"
        (src_app / "Contents/MacOS").mkdir(parents=True)
        (src_app / "Contents/_CodeSignature").mkdir(parents=True)
        (src_app / di.INFO_PLIST_REL).write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
            b'<key>CFBundleIdentifier</key><string>com.apple.MenuBarAgent</string>'
            b'</dict></plist>'
        )
        (src_app / di.EXECUTABLE_REL).write_bytes(arm64e)
        (src_app / di.CODE_RESOURCES_REL).write_bytes(b"<plist/>")

        def fake_run(cmd, check=True, **kwargs):
            if cmd[0] == "codesign" and "--force" in cmd:
                dst_app = Path(cmd[-1])
                dst_exe = dst_app / di.EXECUTABLE_REL
                buf = bytearray(dst_exe.read_bytes())
                cs_off = len(buf)
                buf.extend(sb)
                struct.pack_into("<6I", buf, 0, di.MH_MAGIC_64, di.CPU_TYPE_ARM64, 0x80000002, 2, 1, 16)
                struct.pack_into("<IIII", buf, 32, di.LC_CODE_SIGNATURE, 16, cs_off, len(sb))
                dst_exe.write_bytes(bytes(buf))
            return subprocess.CompletedProcess(cmd, 0)

        def fake_check_output(cmd, **kwargs):
            if "--entitlements" in cmd:
                return ent_xml
            if "-dvvv" in cmd:
                return (
                    f"Identifier={di.BUNDLE_ID}\n"
                    "Format=app bundle with Mach-O thin (arm64e)\n"
                    "Signature=adhoc\n"
                    f"CDHash={expected_cdhash}\n"
                )
            raise AssertionError(f"unexpected check_output: {cmd}")

        return src_app, fake_run, fake_check_output

    def test_build_bundle_refuses_unmanaged_dir_and_symlinks_without_deletion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_app, fake_run, fake_check_output = self._make_fake_codesign_env(root)

            # 1. Ordinary non-empty directory with unrelated files must be rejected and untouched.
            unmanaged = root / "unrelated"
            unmanaged.mkdir()
            keep = unmanaged / "keep.txt"
            keep.write_text("precious-user-data\n")

            # 2. Managed-looking directory that also holds an unrelated file must be rejected.
            mixed = root / "mixed"
            mixed.mkdir()
            (mixed / di.MANIFEST_NAME).write_text(json.dumps({"bundle_id": di.BUNDLE_ID}))
            mixed_keep = mixed / "notes.txt"
            mixed_keep.write_text("do-not-delete\n")

            # 3. Directory with MenuBarAgent.app but missing dynamic-island.json must be rejected.
            no_manifest = root / "no-manifest"
            (no_manifest / "MenuBarAgent.app").mkdir(parents=True)
            (no_manifest / "MenuBarAgent.app/sentinel").write_text("keep\n")

            # 4. Directory with foreign dynamic-island.json must be rejected.
            foreign = root / "foreign"
            foreign.mkdir()
            (foreign / di.MANIFEST_NAME).write_text(json.dumps({"bundle_id": "com.example.other"}))

            # 5. Symlink pointing to an existing directory (and dangling symlink) must be rejected.
            link_to_dir = root / "link-out"
            link_to_dir.symlink_to(unmanaged)
            dangling_link = root / "dangling-out"
            dangling_link.symlink_to(root / "nonexistent-target")

            # 6. Regular file as output path must be rejected.
            reg_file = root / "not-a-dir"
            reg_file.write_text("file-content\n")

            with (
                mock.patch.object(di.sp, "run", side_effect=fake_run),
                mock.patch.object(di.sp, "check_output", side_effect=fake_check_output),
                mock.patch.object(di.shutil, "which", return_value=None),
                mock.patch.object(di.shutil, "rmtree", side_effect=AssertionError("rmtree must not be called")),
            ):
                with self.assertRaisesRegex(ValueError, "unmanaged output directory"):
                    di.build_bundle(src_app, unmanaged)
                with self.assertRaisesRegex(ValueError, "unmanaged output directory"):
                    di.build_bundle(src_app, mixed)
                with self.assertRaisesRegex(ValueError, f"missing {di.MANIFEST_NAME}"):
                    di.build_bundle(src_app, no_manifest)
                with self.assertRaisesRegex(ValueError, f"foreign {di.MANIFEST_NAME}"):
                    di.build_bundle(src_app, foreign)
                with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                    di.build_bundle(src_app, link_to_dir)
                with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                    di.build_bundle(src_app, dangling_link)
                with self.assertRaisesRegex(ValueError, "not a directory"):
                    di.build_bundle(src_app, reg_file)

            self.assertEqual(keep.read_text(), "precious-user-data\n")
            self.assertEqual(mixed_keep.read_text(), "do-not-delete\n")
            self.assertTrue((no_manifest / "MenuBarAgent.app/sentinel").is_file())
            self.assertTrue(link_to_dir.is_symlink())
            self.assertTrue(dangling_link.is_symlink())
            self.assertEqual(reg_file.read_text(), "file-content\n")

    def test_build_bundle_overwrites_managed_dir_and_rolls_back_on_publish_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_app, fake_run, fake_check_output = self._make_fake_codesign_env(root)
            out_dir = root / "managed-out"
            out_dir.mkdir()  # Empty directory is permitted.

            with (
                mock.patch.object(di.sp, "run", side_effect=fake_run),
                mock.patch.object(di.sp, "check_output", side_effect=fake_check_output),
                mock.patch.object(di.shutil, "which", return_value=None),
            ):
                di.build_bundle(src_app, out_dir)

                # Mark previous managed output with a distinct valid manifest sentinel.
                prev_manifest = json.loads((out_dir / di.MANIFEST_NAME).read_text())
                prev_manifest["patch_version"] = 5
                (out_dir / di.MANIFEST_NAME).write_text(json.dumps(prev_manifest, indent=2) + "\n")
                prev_module = (out_dir / di.MODULE_NAME).read_bytes()
                prev_sums = (out_dir / "SHA256SUMS").read_text()

                # Simulate rename failure when swapping stage -> out_dir after backup is moved aside.
                real_rename = os.rename
                resolved_out = out_dir.resolve()

                def flaky_rename(src_p, dst_p):
                    if Path(dst_p) == resolved_out and Path(src_p).name == "out":
                        raise OSError("simulated publish rename failure")
                    return real_rename(src_p, dst_p)

                with mock.patch.object(di.os, "rename", side_effect=flaky_rename):
                    with self.assertRaisesRegex(OSError, "simulated publish rename failure"):
                        di.build_bundle(src_app, out_dir)

                # Previous managed output must be restored intact after failed publish.
                self.assertTrue(out_dir.is_dir())
                restored = json.loads((out_dir / di.MANIFEST_NAME).read_text())
                self.assertEqual(restored["patch_version"], 5)
                self.assertEqual((out_dir / di.MODULE_NAME).read_bytes(), prev_module)
                self.assertEqual((out_dir / "SHA256SUMS").read_text(), prev_sums)
                self.assertTrue((out_dir / "MenuBarAgent.app" / di.EXECUTABLE_REL).is_file())

                # Subsequent clean rebuild replaces the prior managed output cleanly and removes backup dir.
                updated = di.build_bundle(src_app, out_dir)
                self.assertEqual(updated["patch_version"], 6)
                self.assertEqual(json.loads((out_dir / di.MANIFEST_NAME).read_text())["patch_version"], 6)
                leftover_backups = list(root.glob(f".{out_dir.name}.backup-*"))
                self.assertEqual(leftover_backups, [])

    def test_build_bundle_preserves_sibling_backup_on_double_failure_and_reappearance(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_app, fake_run, fake_check_output = self._make_fake_codesign_env(root)

            with (
                mock.patch.object(di.sp, "run", side_effect=fake_run),
                mock.patch.object(di.sp, "check_output", side_effect=fake_check_output),
                mock.patch.object(di.shutil, "which", return_value=None),
            ):
                # (a) Publish rename fails AND restore rename ALSO fails -> old output MUST survive
                #     outside TemporaryDirectory at the exact sibling backup path reported in the error.
                out_double = root / "double-fail"
                di.build_bundle(src_app, out_double)
                m = json.loads((out_double / di.MANIFEST_NAME).read_text())
                m["patch_version"] = 5
                (out_double / di.MANIFEST_NAME).write_text(json.dumps(m, indent=2) + "\n")
                orig_mod = (out_double / di.MODULE_NAME).read_bytes()
                orig_sums = (out_double / "SHA256SUMS").read_text()

                real_rename = os.rename
                resolved_double = out_double.resolve()

                def double_fail_rename(src_p, dst_p):
                    if Path(dst_p) == resolved_double and Path(src_p).name == "out":
                        raise OSError("simulated publish fail")
                    if Path(dst_p) == resolved_double and ".backup-" in str(src_p):
                        raise OSError("simulated restore fail")
                    return real_rename(src_p, dst_p)

                with mock.patch.object(di.os, "rename", side_effect=double_fail_rename):
                    with self.assertRaises(RuntimeError) as ctx:
                        di.build_bundle(src_app, out_double)
                msg = str(ctx.exception)
                self.assertIsInstance(ctx.exception.__cause__, OSError)
                self.assertIn("simulated restore fail", msg)
                self.assertIn("previous output preserved at ", msg)
                backup_path = Path(msg.split("previous output preserved at ", 1)[1].strip())
                self.assertTrue(backup_path.is_dir())
                self.assertEqual(backup_path.parent.parent, root.resolve())
                self.assertTrue(backup_path.parent.name.startswith(f".{out_double.name}.backup-"))
                self.assertEqual(json.loads((backup_path / di.MANIFEST_NAME).read_text())["patch_version"], 5)
                self.assertEqual((backup_path / di.MODULE_NAME).read_bytes(), orig_mod)
                self.assertEqual((backup_path / "SHA256SUMS").read_text(), orig_sums)
                self.assertTrue((backup_path / "MenuBarAgent.app" / di.EXECUTABLE_REL).is_file())
                self.assertEqual(list(root.glob(".di-stage-*")), [])

                # (b) Publish fails AND out_dir reappears between renames (both directory and symlink) ->
                #     reappeared path stays untouched AND old output survives at reported sibling backup.
                for kind in ("dir", "symlink"):
                    with self.subTest(reappeared=kind):
                        out_re = root / f"reappear-{kind}"
                        di.build_bundle(src_app, out_re)
                        m2 = json.loads((out_re / di.MANIFEST_NAME).read_text())
                        m2["patch_version"] = 5
                        (out_re / di.MANIFEST_NAME).write_text(json.dumps(m2, indent=2) + "\n")
                        orig_mod2 = (out_re / di.MODULE_NAME).read_bytes()
                        resolved_re = out_re.resolve()
                        re_target = root / f"external-{kind}"
                        re_target.mkdir()
                        (re_target / "concurrent.txt").write_text("concurrent-owner\n")

                        def reappear_rename(src_p, dst_p):
                            if Path(dst_p) == resolved_re and Path(src_p).name == "out":
                                if kind == "dir":
                                    resolved_re.mkdir()
                                    (resolved_re / "concurrent.txt").write_text("concurrent-dir\n")
                                else:
                                    resolved_re.symlink_to(re_target)
                                raise OSError("simulated publish fail after target reappeared")
                            return real_rename(src_p, dst_p)

                        with mock.patch.object(di.os, "rename", side_effect=reappear_rename):
                            with self.assertRaises(RuntimeError) as ctx2:
                                di.build_bundle(src_app, out_re)
                        msg2 = str(ctx2.exception)
                        self.assertIsInstance(ctx2.exception.__cause__, OSError)
                        self.assertIn("target path reappeared before rollback", msg2)
                        backup_path2 = Path(msg2.split("previous output preserved at ", 1)[1].strip())
                        self.assertTrue(backup_path2.is_dir())
                        self.assertEqual(json.loads((backup_path2 / di.MANIFEST_NAME).read_text())["patch_version"], 5)
                        self.assertEqual((backup_path2 / di.MODULE_NAME).read_bytes(), orig_mod2)
                        if kind == "dir":
                            self.assertEqual((out_re / "concurrent.txt").read_text(), "concurrent-dir\n")
                        else:
                            self.assertTrue(out_re.is_symlink())
                            self.assertEqual((re_target / "concurrent.txt").read_text(), "concurrent-owner\n")


class TestDynamicIslandTrustCache(unittest.TestCase):
    def test_module_format_and_parity_with_unixnu_script(self):
        cd1 = "37ed48e10105c2842cda0cdcce9259e41348626f"
        cd2 = "1111111111111111111111111111111111111111"
        base_mod = di.build_trust_module([cd2])
        self.assertEqual(len(base_mod), 48)
        mod = di.build_trust_module([cd1])
        self.assertEqual(len(mod), 48)
        mod_uuid, hashes = di.parse_trust_module(mod)
        self.assertEqual(hashes, [cd1])
        self.assertEqual(
            mod_uuid,
            uuid.uuid5(uuid.NAMESPACE_URL, "org.unixnu.owner:" + cd1).bytes,
        )

        base_bundle = _make_minimal_trustcache([base_mod])
        appended = di.append_module_to_trustcache(base_bundle, mod)
        mods = di.parse_trustcache_bundle(appended)
        self.assertEqual(mods, [base_mod, mod])

        # Reject duplicate module UUID.
        with self.assertRaisesRegex(ValueError, "already contains"):
            di.append_module_to_trustcache(appended, mod)

        # Reject bad entry tail, bad version, unsorted entries.
        bad_tail = bytearray(mod)
        bad_tail[-1] = 1
        with self.assertRaisesRegex(ValueError, "entry tail"):
            di.parse_trust_module(bytes(bad_tail))
        bad_ver = bytearray(mod)
        struct.pack_into("<I", bad_ver, 0, 1)
        with self.assertRaisesRegex(ValueError, "version=2"):
            di.parse_trust_module(bytes(bad_ver))

        # Byte-for-byte parity with UniXNU scripts/trust-append-module.py.
        if TRUST_APPEND.is_file():
            with tempfile.TemporaryDirectory() as td:
                t = Path(td)
                src = t / "base.trustcache"
                dst = t / "out.trustcache"
                src.write_bytes(base_bundle)
                subprocess.run(
                    [sys.executable, "-B", str(TRUST_APPEND), str(src), str(dst), cd1],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(appended, dst.read_bytes())

    def test_esp_export_dynamic_island_opt_in_and_fail_closed(self):
        cd_base = "1111111111111111111111111111111111111111"
        cd_di = "37ed48e10105c2842cda0cdcce9259e41348626f"
        base_tc = _make_minimal_trustcache([di.build_trust_module([cd_base])])
        di_mod = di.build_trust_module([cd_di])

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            folder = base / "cand"
            folder.mkdir()
            root = base / "pkg"
            root.mkdir()
            stub = base / "stub"
            stub.write_bytes(b"x")
            menu = (
                '[[driver]]\npath = "Drivers/Gaokun3SlBounce.efi"\n'
                '[[driver]]\npath = "Drivers/DarwinBoot.efi"\n'
                '[[entry]]\ntitle = "Gaokun - D39"\npath = "Payloads/kernel-d31.macho"\n'
                'args = "-v keepsyms=1 gk-di=1"\n'
            ).encode()
            (root / "unixnu.toml").write_bytes(menu)
            (root / "kernel-d31.macho").write_bytes(
                b"gk-di\0GK3DI on=1 stage=%d rc=%d rb=%s urc=%d\n"
                b"GK3DI on=%d stage=%d rc=%d rb=%s urc=%d\0"
                b"gaokun_dynamic_island\0unmount_failed\0stock_verify_failed\0"
            )
            wifi_tc = folder / "Wifi.trustcache"
            wifi_tc.write_bytes(base_tc)
            di_dir = base / "di-out"
            di_dir.mkdir()
            (di_dir / di.MODULE_NAME).write_bytes(di_mod)

            pkg = mock.Mock(OUT=base, MENU="unixnu.toml", D31="kernel-d31.macho", DYNAMIC_ISLAND="gk-di")
            pkg.package.return_value = root, {}
            pkg.menu.return_value = menu
            pkg.effective.return_value = {"gk-di": "1"}
            pkg.service_trust.return_value = wifi_tc

            # 1. Fail closed when gk-di=1 is requested without --dynamic-island or staged DynamicIsland.trustcache.
            dest_fail = base / "export-fail"
            cmd_fail = ["esp_export", "--output", str(dest_fail), "--package", folder.name, "--boot-args", "gk-di=1"]
            for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                cmd_fail += [opt, str(stub)]
            with mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_fail):
                with self.assertRaisesRegex(SystemExit, "requires --dynamic-island"):
                    esp_export.main()
            self.assertFalse(dest_fail.exists())

            # 2. Succeed when --dynamic-island <dir> is provided; base Wifi.trustcache remains untouched.
            dest_ok = base / "export-ok"
            cmd_ok = [
                "esp_export",
                "--output", str(dest_ok),
                "--package", folder.name,
                "--boot-args", "gk-di=1",
                "--dynamic-island", str(di_dir),
            ]
            for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                cmd_ok += [opt, str(stub)]
            with mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_ok):
                esp_export.main()
            exported_tc = (dest_ok / "kernel-d31.macho.trustcache").read_bytes()
            self.assertEqual(exported_tc, di.append_module_to_trustcache(base_tc, di_mod))
            self.assertEqual(wifi_tc.read_bytes(), base_tc)

            # 3. Also succeed when candidate already has per-base staged trustcache matching Wifi.trustcache.
            staged_wifi = folder / di.staged_trust_name("Wifi.trustcache")
            staged_wifi.write_bytes(exported_tc)
            dest_staged = base / "export-staged"
            cmd_staged = ["esp_export", "--output", str(dest_staged), "--package", folder.name, "--boot-args", "gk-di=1"]
            for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                cmd_staged += [opt, str(stub)]
            with mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_staged):
                esp_export.main()
            self.assertEqual((dest_staged / "kernel-d31.macho.trustcache").read_bytes(), exported_tc)

            # 4. Reject mismatched staged trustcache (stale base) unless --dynamic-island is passed.
            other_base = _make_minimal_trustcache([di.build_trust_module(["2222222222222222222222222222222222222222"])])
            staged_wifi.write_bytes(di.append_module_to_trustcache(other_base, di_mod))
            dest_mismatch = base / "export-mismatch"
            cmd_mismatch = ["esp_export", "--output", str(dest_mismatch), "--package", folder.name, "--boot-args", "gk-di=1"]
            for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                cmd_mismatch += [opt, str(stub)]
            with mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_mismatch):
                with self.assertRaisesRegex(SystemExit, "does not match selected trustcache"):
                    esp_export.main()
            self.assertFalse(dest_mismatch.exists())

            # 5. Reject contradictory --dynamic-island when gk-di is omitted, no --boot-args, or gk-di=0.
            for label, boot_args, eff in (
                ("no-boot-args", None, {}),
                ("omitted-flag", "gk3=1", {"gaokun-wifi": "5"}),
                ("explicit-off", "gk3=1 gk-di=0", {"gaokun-wifi": "5", "gk-di": "0"}),
            ):
                pkg.effective.return_value = eff
                dest_contra = base / f"export-contra-{label}"
                cmd_contra = ["esp_export", "--output", str(dest_contra), "--package", folder.name, "--dynamic-island", str(di_dir)]
                if boot_args is not None:
                    cmd_contra += ["--boot-args", boot_args]
                for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                    cmd_contra += [opt, str(stub)]
                with self.subTest(case=label), mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_contra):
                    with self.assertRaisesRegex(SystemExit, "--dynamic-island requires gk-di=1"):
                        esp_export.main()
                self.assertFalse(dest_contra.exists())

            # 6. Disabled export (gk-di=0 or omitted) WITHOUT --dynamic-island preserves original base trustcache
            #    even when staged DynamicIsland.*.trustcache files exist in the candidate folder.
            staged_wifi.write_bytes(exported_tc)
            for label, boot_args, eff in (
                ("omitted", "gk3=1", {"gaokun-wifi": "5"}),
                ("disabled", "gk3=1 gk-di=0", {"gaokun-wifi": "5", "gk-di": "0"}),
            ):
                pkg.effective.return_value = eff
                off_menu = (
                    '[[driver]]\npath = "Drivers/Gaokun3SlBounce.efi"\n'
                    '[[driver]]\npath = "Drivers/DarwinBoot.efi"\n'
                    '[[entry]]\ntitle = "Gaokun - D39"\npath = "Payloads/kernel-d31.macho"\n'
                    f'args = "-v keepsyms=1 {boot_args}"\n'
                ).encode()
                pkg.menu.return_value = off_menu
                dest_off = base / f"export-off-{label}"
                cmd_off = ["esp_export", "--output", str(dest_off), "--package", folder.name, "--boot-args", boot_args]
                for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                    cmd_off += [opt, str(stub)]
                with self.subTest(off_case=label), mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_off):
                    esp_export.main()
                self.assertEqual((dest_off / "kernel-d31.macho.trustcache").read_bytes(), base_tc)

    def test_stage_dynamic_island_trust_multi_menu_and_export_consistency(self):
        cd_desktop = "1111111111111111111111111111111111111111"
        cd_osk = "2222222222222222222222222222222222222222"
        cd_wifi = "4444444444444444444444444444444444444444"
        cd_di = "37ed48e10105c2842cda0cdcce9259e41348626f"
        m_desktop = di.build_trust_module([cd_desktop])
        m_osk = di.build_trust_module([cd_osk])
        m_wifi = di.build_trust_module([cd_wifi])
        di_mod = di.build_trust_module([cd_di])

        tc_desktop = _make_minimal_trustcache([m_desktop])
        tc_keyboard = _make_minimal_trustcache([m_desktop, m_osk])
        tc_wifi = _make_minimal_trustcache([m_desktop, m_osk, m_wifi])

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            layout = work / "layout.json"
            volumes = {k: str(uuid.uuid4()) for k in ("os", "data", "app", "systemos", "container")}
            layout.write_text(json.dumps(dict(volumes, bytes=4096)))
            folder = work / "cand"
            folder.mkdir()
            (folder / "kernel.macho").write_bytes(b"stub-kernel")
            (folder / "Desktop.trustcache").write_bytes(tc_desktop)
            (folder / "Keyboard.trustcache").write_bytes(tc_keyboard)
            (folder / "Wifi.trustcache").write_bytes(tc_wifi)
            mod_dir = work / "di"
            mod_dir.mkdir()
            (mod_dir / di.MODULE_NAME).write_bytes(di_mod)

            # Stage via device_package.stage_dynamic_island_trust() with real service_trust() routing.
            env = dict(os.environ, GK3_OS="26C62", GK3_APFS_LAYOUT=str(layout))
            subprocess.run(
                [
                    sys.executable, "-B", "-c",
                    f"import sys; from pathlib import Path; from unittest import mock\n"
                    f"sys.path.insert(0, {str(ROOT / 'tools/_lib')!r})\n"
                    "import device_package as dp, osk\n"
                    "from wifi import services as wifi_services\n"
                    "with mock.patch.object(osk, 'validate_cache'), mock.patch.object(wifi_services, 'validate'):\n"
                    f"    staged = dp.stage_dynamic_island_trust(Path({str(folder)!r}), Path({str(mod_dir)!r}))\n"
                    "    names = [p.name for p in staged]\n"
                    "    assert names == ['DynamicIsland.Desktop.trustcache', 'DynamicIsland.Keyboard.trustcache', 'DynamicIsland.Wifi.trustcache'], names\n"
                    f"    single = dp.stage_dynamic_island_trust(Path({str(folder)!r}), Path({str(mod_dir)!r}), selected={{'gaokun-osk': '1'}})\n"
                    "    assert [p.name for p in single] == ['DynamicIsland.Keyboard.trustcache']\n",
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )

            # Base trustcaches must stay byte-identical and each per-base sidecar must match its own base.
            self.assertEqual((folder / "Desktop.trustcache").read_bytes(), tc_desktop)
            self.assertEqual((folder / "Keyboard.trustcache").read_bytes(), tc_keyboard)
            self.assertEqual((folder / "Wifi.trustcache").read_bytes(), tc_wifi)
            expected_by_base = {
                "Desktop.trustcache": di.append_module_to_trustcache(tc_desktop, di_mod),
                "Keyboard.trustcache": di.append_module_to_trustcache(tc_keyboard, di_mod),
                "Wifi.trustcache": di.append_module_to_trustcache(tc_wifi, di_mod),
            }
            for base_name, exp_bytes in expected_by_base.items():
                self.assertEqual((folder / di.staged_trust_name(base_name)).read_bytes(), exp_bytes)

            # Exporting Desktop-only, Keyboard-only, and Wi-Fi gk-di=1 menus from the SAME candidate
            # must all succeed cleanly without --dynamic-island when all three base files coexist.
            root = work / "pkg"
            root.mkdir()
            stub = work / "stub"
            stub.write_bytes(b"x")
            (root / "kernel-d31.macho").write_bytes(
                b"gk-di\0GK3DI on=1 stage=%d rc=%d rb=%s urc=%d\n"
                b"GK3DI on=%d stage=%d rc=%d rb=%s urc=%d\0"
                b"gaokun_dynamic_island\0unmount_failed\0stock_verify_failed\0"
            )
            menu = (
                '[[driver]]\npath = "Drivers/Gaokun3SlBounce.efi"\n'
                '[[driver]]\npath = "Drivers/DarwinBoot.efi"\n'
                '[[entry]]\ntitle = "Gaokun - D39"\npath = "Payloads/kernel-d31.macho"\n'
                'args = "-v keepsyms=1 gk-di=1"\n'
            ).encode()
            (root / "unixnu.toml").write_bytes(menu)

            pkg = mock.Mock(OUT=work, MENU="unixnu.toml", D31="kernel-d31.macho", DYNAMIC_ISLAND="gk-di")
            pkg.package.return_value = root, {}
            pkg.menu.return_value = menu

            def fake_service_trust(cand_folder, sel):
                if sel.get("gaokun-wifi") == "5":
                    return cand_folder / "Wifi.trustcache"
                if sel.get("gaokun-osk") == "1":
                    return cand_folder / "Keyboard.trustcache"
                return cand_folder / "Desktop.trustcache"

            pkg.service_trust.side_effect = fake_service_trust

            for label, eff, base_name in (
                ("desktop", {"gk-di": "1"}, "Desktop.trustcache"),
                ("keyboard", {"gaokun-osk": "1", "gk-di": "1"}, "Keyboard.trustcache"),
                ("wifi", {"gaokun-wifi": "5", "gk-di": "1"}, "Wifi.trustcache"),
            ):
                pkg.effective.return_value = eff
                dest = work / f"exp-{label}"
                cmd = ["esp_export", "--output", str(dest), "--package", folder.name, "--boot-args", "gk-di=1"]
                for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                    cmd += [opt, str(stub)]
                with self.subTest(menu=label), mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd):
                    esp_export.main()
                self.assertEqual((dest / "kernel-d31.macho.trustcache").read_bytes(), expected_by_base[base_name])

            # Tampering Desktop sidecar with Wifi-based trustcache must still be rejected on Desktop export.
            (folder / di.staged_trust_name("Desktop.trustcache")).write_bytes(expected_by_base["Wifi.trustcache"])
            pkg.effective.return_value = {"gk-di": "1"}
            dest_bad = work / "exp-desktop-bad"
            cmd_bad = ["esp_export", "--output", str(dest_bad), "--package", folder.name, "--boot-args", "gk-di=1"]
            for opt in ("--loader", "--darwinboot", "--slbounce", "--tcblaunch"):
                cmd_bad += [opt, str(stub)]
            with mock.patch.dict(sys.modules, {"device_package": pkg}), mock.patch.object(sys, "argv", cmd_bad):
                with self.assertRaisesRegex(SystemExit, "does not match selected trustcache Desktop.trustcache"):
                    esp_export.main()
            self.assertFalse(dest_bad.exists())

    def test_build_kernel_rejects_dynamic_island_with_non_stable_variants(self):
        import build_kernel

        cd_di = "37ed48e10105c2842cda0cdcce9259e41348626f"
        di_mod = di.build_trust_module([cd_di])
        with tempfile.TemporaryDirectory() as td:
            di_dir = Path(td) / "di"
            di_dir.mkdir()
            (di_dir / di.MODULE_NAME).write_bytes(di_mod)

            for variant in ("display-irq", "usb-report"):
                for extra in ([], ["--package-only"]):
                    argv = ["build_kernel.py", "--skip-wifi", "--variant", variant, "--dynamic-island", str(di_dir), *extra]
                    with (
                        self.subTest(variant=variant, extra=extra),
                        mock.patch.object(build_kernel, "_run_lib") as run_lib,
                        mock.patch.object(sys, "argv", argv),
                    ):
                        with self.assertRaises(SystemExit) as ctx:
                            build_kernel.main()
                        self.assertEqual(ctx.exception.code, 2)
                        run_lib.assert_not_called()

            # Default (no --variant) and explicit --variant stable continue to work cleanly.
            for extra_variant in ([], ["--variant", "stable"]):
                argv = ["build_kernel.py", "--skip-wifi", *extra_variant, "--dynamic-island", str(di_dir)]
                with (
                    self.subTest(allowed_variant=extra_variant),
                    mock.patch.object(build_kernel, "_run_lib") as run_lib,
                    mock.patch.object(sys, "argv", argv),
                ):
                    build_kernel.main()
                expected_dev = ("device.py", *extra_variant)
                self.assertEqual(
                    [c.args for c in run_lib.call_args_list],
                    [expected_dev, ("device_package.py", "--dynamic-island", str(di_dir))],
                )


class TestDynamicIslandKernelOverlay(unittest.TestCase):
    def test_patch_wired_and_daily_args_untouched(self):
        self.assertTrue(PATCH.is_file())
        daily = (ROOT / "board/gaokun3/configs/rework-daily.args").read_text().strip()
        self.assertNotIn("gk-di", daily)

        dev_text = DEVICE.read_text()
        self.assertIn('"dynamic-island-overlay.patch"', dev_text)

        env = dict(os.environ)
        if not (ROOT / ".build/26C62/layout.json").is_file():
            env.setdefault("GK3_OS", "26C5035r")
        subprocess.run(
            [
                sys.executable, "-c",
                f"import sys; sys.path.insert(0, {str(ROOT / 'tools/_lib')!r}); "
                "import device\n"
                "for assertions in (False, True):\n"
                "    patches = device.xnu_base_patches(assertions=assertions)\n"
                "    assert 'dynamic-island-overlay.patch' in patches\n",
            ],
            env=env,
            check=True,
        )

    def test_no_apple_binaries_tracked_in_git(self):
        tracked = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
        bad = [p for p in tracked if "MenuBarAgent" in p or p.endswith(".module")]
        self.assertEqual(bad, [], f"unexpected Apple/trustcache artifacts tracked in Git: {bad}")

    def test_patch_applies_zero_fuzz_and_preserves_downstream_patches(self):
        patch_text = PATCH.read_text()
        self.assertIn("--- a/bsd/kern/kern_exec.c", patch_text)
        self.assertNotIn("security/mac_process.c", patch_text)
        self.assertNotIn("gaokun_di_launch_constraint_match", patch_text)
        self.assertNotIn("no-lc=1", patch_text)
        self.assertIn("gaokun_di_verify_stock", patch_text)
        self.assertIn("unmount_failed", patch_text)
        self.assertIn("stock_verify_failed", patch_text)

        feed_root = next((p for p in XNU_FEED_ROOT_CANDIDATES if (p / "bsd/kern/kern_exec.c").is_file()), None)
        plist_path = next((p for p in XNU_PATCHLIST_CANDIDATES if p.is_file()), None)
        if feed_root is None or plist_path is None:
            self.skipTest("26C62 XNU feed not staged locally")

        targets = ("bsd/kern/kern_exec.c",)

        def extract_target_diffs(p: Path) -> str:
            txt = p.read_text(errors="replace")
            if not any(rel in txt for rel in targets):
                return ""
            out, keep = [], False
            for line in txt.splitlines(True):
                if line.startswith("diff --git "):
                    keep = any(rel in line for rel in targets)
                elif line.startswith("--- a/"):
                    keep = any(line.startswith(f"--- a/{rel}") for rel in targets)
                if keep:
                    out.append(line)
            return "".join(out)

        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            for rel in targets:
                dst = t / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((feed_root / rel).read_bytes())

            pre, post = [], []
            seen_scanout = False
            for pstr in plist_path.read_text().splitlines():
                p = Path(pstr)
                if p.name == "scanout.patch":
                    seen_scanout = True
                (post if seen_scanout else pre).append(p)

            for p in pre:
                sub = extract_target_diffs(p)
                if sub:
                    subprocess.run(
                        ["patch", "-p1", "--batch", "--no-backup-if-mismatch"],
                        input=sub, text=True, cwd=t, check=True, capture_output=True,
                    )

            # Zero-fuzz apply of dynamic-island-overlay.patch on bsd/kern/kern_exec.c.
            subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=t, check=True, capture_output=True, text=True)
            subprocess.run(
                ["patch", "-p1", "--fuzz=0", "--batch", "--no-backup-if-mismatch"],
                input=patch_text, text=True, cwd=t, check=True, capture_output=True,
            )

            # Every subsequent board patch touching kern_exec.c must still apply cleanly.
            for p in post:
                sub = extract_target_diffs(p)
                if sub:
                    subprocess.run(
                        ["patch", "-p1", "--batch", "--no-backup-if-mismatch"],
                        input=sub, text=True, cwd=t, check=True, capture_output=True,
                    )

    def test_kernel_overlay_c_logic_under_asan_ubsan(self):
        """Compile the exact C code from dynamic-island-overlay.patch under ASan/UBSan
        and exhaustively exercise overlay mount logic, explicit rollback state reporting,
        unmount error handling (EBUSY/non-EBUSY/copyout), and post-unmount stock verification."""
        added_c = _extract_added_c_from_patch()
        harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NATIVE_OWNER_DATA_MOUNT_POINT "/System/Volumes/Data"
#define VNODE_LOOKUP_NOFOLLOW_ANY 0x80
#define MNT_NOSUID 0x00000008
#define MNT_DONTBROWSE 0x00100000
#define MNT_UNION 0x00000020
#define MNT_FORCE 0x00080000
#define MNT_NOFOLLOW 0x08000000
#define CTLTYPE_STRING 3
#define CTLFLAG_RD 0x80000000
#define CTLFLAG_LOCKED 0x00400000
#define OID_AUTO (-1)
#define NULLVP ((vnode_t)NULL)

typedef uint64_t user_addr_t;
typedef struct proc *proc_t;
typedef struct vfs_context *vfs_context_t;
typedef struct statfs_mock { char f_fstypename[16]; } statfs_mock_t;
typedef struct mount { statfs_mock_t sfs; } *mount_t;
enum vtype { VNON, VREG, VDIR, VLNK };
typedef struct vnode {
    mount_t mnt;
    enum vtype type;
    uint32_t uid;
    uint16_t mode;
    uint32_t nlink;
    uint64_t size;
    uint64_t fileid;
    int ref;
} *vnode_t;

struct vnode_attr {
    uint32_t wanted;
    uint32_t supported;
    uint32_t va_uid;
    uint16_t va_mode;
    uint32_t va_nlink;
    uint64_t va_data_size;
    uint64_t va_fileid;
};
#define VATTR_INIT(v) memset((v), 0, sizeof(*(v)))
#define VATTR_BIT_va_uid 1u
#define VATTR_BIT_va_mode 2u
#define VATTR_BIT_va_nlink 4u
#define VATTR_BIT_va_data_size 8u
#define VATTR_BIT_va_fileid 16u
#define VATTR_WANTED(v, f) ((v)->wanted |= VATTR_BIT_##f)
#define VATTR_IS_SUPPORTED(v, f) (((v)->supported & VATTR_BIT_##f) != 0)

struct sysctl_oid;
struct sysctl_req {
    void *newptr;
    char out[128];
    size_t out_len;
};
#define SYSCTL_HANDLER_ARGS (struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req)
#define SYSCTL_PROC(parent, nbr, name, kind, a1, a2, fn, fmt, desc) static int (*const _reg_##name) SYSCTL_HANDLER_ARGS = (fn);
static int SYSCTL_OUT(struct sysctl_req *req, const void *p, size_t n) {
    assert(n <= sizeof(req->out));
    memcpy(req->out, p, n);
    req->out_len = n;
    return 0;
}

static struct mount g_data_mnt = {{"apfs"}};
static struct mount g_sys_mnt = {{"apfs"}};
static struct mount g_bind_mnt = {{"bindfs"}};

typedef struct {
    const char *path;
    struct vnode vn;
    int lookup_err;
    bool present;
} MockEntry;

static MockEntry g_fs[16];
static size_t g_fs_n = 0;
static int g_boot_di = -1;
static int g_lookups = 0;
static int g_live_refs = 0;
static int g_bind_calls = 0;
static int g_bind_flags = 0;
static int g_bind_rc = 0;
static bool g_bind_mounted = false;
static bool g_bind_updates_verify = true;
static bool g_bind_verify_present = true;
static uint64_t g_bind_verify_fileid = 0x51a7f00du;
static int g_getattr_err = 0;
static int g_copyout_rc = 0;
static int g_unmount_calls = 0;
static int g_unmount_flags_history[4] = {0, 0, 0, 0};
static int g_unmount_busy_once = 0;
static int g_unmount_rc = 0;
static bool g_unmount_restores_stock = true;
static bool g_stock_after_unmount_present = true;
static uint16_t g_stock_after_unmount_mode = 0755;
static uint64_t g_stock_after_unmount_size = 4096;
static mount_t g_stock_after_unmount_exe_mnt = NULL;
static char g_scratch_path[256];

struct unmount_args {
    user_addr_t path;
    int flags;
};

static int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
    assert(uaddr == 0x440u);
    assert(len > 0 && len <= sizeof(g_scratch_path));
    if (g_copyout_rc != 0) {
        return g_copyout_rc;
    }
    memcpy(g_scratch_path, kaddr, len);
    return 0;
}

static int unmount(proc_t p, struct unmount_args *uap, int32_t *retval) {
    (void)p; (void)retval;
    assert(uap->path == 0x440u);
    assert(strcmp(g_scratch_path, "/System/Library/CoreServices/MenuBarAgent.app") == 0);
    assert(g_live_refs == 0); /* No vnode refs held across unmount */
    if (g_unmount_calls < 4) {
        g_unmount_flags_history[g_unmount_calls] = uap->flags;
    }
    g_unmount_calls++;
    if (g_unmount_busy_once && g_unmount_calls == 1) {
        assert((uap->flags & MNT_FORCE) == 0);
        return EBUSY;
    }
    if (g_unmount_rc != 0) {
        return g_unmount_rc;
    }
    assert(g_bind_mounted);
    g_bind_mounted = false;
    if (!g_unmount_restores_stock) {
        /* Simulate bogus/stale mount state after unmount returns 0 */
        return 0;
    }
    for (size_t i = 0; i < g_fs_n; ++i) {
        if (strcmp(g_fs[i].path, "/System/Library/CoreServices/MenuBarAgent.app") == 0) {
            g_fs[i].vn.mnt = &g_sys_mnt;
            g_fs[i].vn.type = VDIR;
            g_fs[i].present = true;
        } else if (strcmp(g_fs[i].path, "/System/Library/CoreServices/MenuBarAgent.app/Contents/MacOS/MenuBarAgent") == 0) {
            g_fs[i].vn.mnt = g_stock_after_unmount_exe_mnt ? g_stock_after_unmount_exe_mnt : &g_sys_mnt;
            g_fs[i].vn.type = VREG;
            g_fs[i].vn.mode = g_stock_after_unmount_mode;
            g_fs[i].vn.size = g_stock_after_unmount_size;
            g_fs[i].vn.fileid = 301u;
            g_fs[i].present = g_stock_after_unmount_present;
        }
    }
    return 0;
}

static vfs_context_t vfs_context_current(void) { return (vfs_context_t)1; }
static mount_t vnode_mount(vnode_t vp) { return vp->mnt; }
static enum vtype vnode_vtype(vnode_t vp) { return vp->type; }
static statfs_mock_t *vfs_statfs(mount_t m) { return &m->sfs; }
static void vnode_put(vnode_t vp) { assert(vp->ref > 0); vp->ref--; g_live_refs--; }

static bool PE_parse_boot_argn(const char *name, void *buf, int sz) {
    assert(strcmp(name, "gk-di") == 0);
    if (g_boot_di < 0) return false;
    uint32_t v = (uint32_t)g_boot_di;
    assert(sz == (int)sizeof(v));
    memcpy(buf, &v, sizeof(v));
    return true;
}

static int vnode_lookup(const char *path, int flags, vnode_t *vpp, vfs_context_t ctx) {
    (void)ctx;
    assert(flags == VNODE_LOOKUP_NOFOLLOW_ANY);
    g_lookups++;
    for (size_t i = 0; i < g_fs_n; ++i) {
        if (strcmp(g_fs[i].path, path) == 0) {
            if (!g_fs[i].present) return ENOENT;
            if (g_fs[i].lookup_err) return g_fs[i].lookup_err;
            g_fs[i].vn.ref++;
            g_live_refs++;
            *vpp = &g_fs[i].vn;
            return 0;
        }
    }
    return ENOENT;
}

static int vnode_getattr(vnode_t vp, struct vnode_attr *va, vfs_context_t ctx) {
    (void)ctx;
    if (g_getattr_err) return g_getattr_err;
    va->va_uid = vp->uid;
    va->va_mode = vp->mode;
    va->va_nlink = vp->nlink;
    va->va_data_size = vp->size;
    va->va_fileid = vp->fileid;
    va->supported = va->wanted;
    return 0;
}

static int native_cryptex_os_bind(proc_t p, user_addr_t scratch, const char *source, const char *point, int flags) {
    (void)p; (void)scratch;
    assert(strcmp(source, "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app") == 0);
    assert(strcmp(point, "/System/Library/CoreServices/MenuBarAgent.app") == 0);
    g_bind_calls++;
    g_bind_flags = flags;
    if (g_bind_rc == 0) {
        g_bind_mounted = true;
        for (size_t i = 0; i < g_fs_n; ++i) {
            if (strcmp(g_fs[i].path, "/System/Library/CoreServices/MenuBarAgent.app") == 0) {
                g_fs[i].vn.mnt = &g_bind_mnt;
            } else if (strcmp(g_fs[i].path, "/System/Library/CoreServices/MenuBarAgent.app/Contents/MacOS/MenuBarAgent") == 0) {
                if (!g_bind_verify_present) {
                    g_fs[i].present = false;
                } else if (g_bind_updates_verify) {
                    g_fs[i].present = true;
                    g_fs[i].vn.mnt = &g_bind_mnt;
                    g_fs[i].vn.type = VREG;
                    g_fs[i].vn.fileid = g_bind_verify_fileid;
                }
            }
        }
    }
    return g_bind_rc;
}

/* Exact kernel code under test from dynamic-island-overlay.patch */
""" + added_c + r"""

static void reset_fs(void) {
    g_fs_n = 0;
    g_lookups = 0;
    g_live_refs = 0;
    g_bind_calls = 0;
    g_bind_flags = 0;
    g_bind_rc = 0;
    g_bind_mounted = false;
    g_bind_updates_verify = true;
    g_bind_verify_present = true;
    g_bind_verify_fileid = 0x51a7f00du;
    g_getattr_err = 0;
    g_copyout_rc = 0;
    g_unmount_calls = 0;
    memset(g_unmount_flags_history, 0, sizeof(g_unmount_flags_history));
    g_unmount_busy_once = 0;
    g_unmount_rc = 0;
    g_unmount_restores_stock = true;
    g_stock_after_unmount_present = true;
    g_stock_after_unmount_mode = 0755;
    g_stock_after_unmount_size = 4096;
    g_stock_after_unmount_exe_mnt = NULL;
    memset(g_scratch_path, 0, sizeof(g_scratch_path));
    gaokun_di_enabled = 0;
    gaokun_di_stage = 0;
    gaokun_di_status = 0;
    gaokun_di_rollback = GAOKUN_DI_RB_NONE;
    gaokun_di_unmount_rc = 0;

    const char *dirs[] = {
        "/System/Volumes/Data/private/var/gaokun3",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents/MacOS",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents/_CodeSignature",
    };
    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); ++i) {
        g_fs[g_fs_n++] = (MockEntry){ dirs[i], { &g_data_mnt, VDIR, 0, 0755, 2, 0, 100u + i, 0 }, 0, true };
    }
    const char *files[] = {
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents/MacOS/MenuBarAgent",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents/Info.plist",
        "/System/Volumes/Data/private/var/gaokun3/dynamic-island/MenuBarAgent.app/Contents/_CodeSignature/CodeResources",
    };
    for (size_t i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        g_fs[g_fs_n++] = (MockEntry){ files[i], { &g_data_mnt, VREG, 0, (uint16_t)(i == 0 ? 0755 : 0644), 1, 4096, 200u + i, 0 }, 0, true };
    }
    g_fs[g_fs_n++] = (MockEntry){ "/System/Library/CoreServices/MenuBarAgent.app", { &g_sys_mnt, VDIR, 0, 0755, 2, 0, 300u, 0 }, 0, true };
    g_fs[g_fs_n++] = (MockEntry){ "/System/Library/CoreServices/MenuBarAgent.app/Contents/MacOS/MenuBarAgent", { &g_sys_mnt, VREG, 0, 0755, 1, 4096, 301u, 0 }, 0, true };
}

static void check_sysctl(const char *expected) {
    struct sysctl_req req;
    memset(&req, 0, sizeof(req));
    assert(_reg_gaokun_dynamic_island(NULL, NULL, 0, &req) == 0);
    assert(req.out_len == strlen(expected) + 1);
    assert(strcmp(req.out, expected) == 0);
    req.newptr = (void *)1;
    assert(_reg_gaokun_dynamic_island(NULL, NULL, 0, &req) == EPERM);
}

int main(void) {
    /* 1. Default OFF (boot-arg absent or 0): zero VFS calls, zero mounts. */
    reset_fs();
    g_boot_di = -1;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_lookups == 0 && g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=0 stage=0 rc=0 rb=none urc=0");

    reset_fs();
    g_boot_di = 0;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_lookups == 0 && g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=0 stage=0 rc=0 rb=none urc=0");

    /* 2. Valid gk-di=1 boot: non-union read-only bindfs mount succeeds (stage=4, rc=0, rb=none). */
    reset_fs();
    g_boot_di = 1;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 0);
    assert((g_bind_flags & MNT_UNION) == 0);
    assert(g_bind_flags == (MNT_NOSUID | MNT_DONTBROWSE));
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=4 rc=0 rb=none urc=0");

    /* 3. Missing source bundle falls back cleanly before bind (ENOENT, 0 mounts). */
    reset_fs();
    g_boot_di = 1;
    g_fs[2].present = false;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_unmount_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=2 rb=none urc=0");

    /* 4. Non-root owner or group/world-writable backing dir refused (EPERM). */
    reset_fs();
    g_boot_di = 1;
    g_fs[2].vn.uid = 501;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    reset_fs();
    g_boot_di = 1;
    g_fs[6].vn.mode = 0775;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    /* 5. Non-executable binary or hardlink (nlink != 1) refused (EPERM). */
    reset_fs();
    g_boot_di = 1;
    g_fs[6].vn.mode = 0644;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    reset_fs();
    g_boot_di = 1;
    g_fs[6].vn.nlink = 2;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    /* 6. Mount point on Data volume or already bindfs refused before bind (EPERM). */
    reset_fs();
    g_boot_di = 1;
    g_fs[9].vn.mnt = &g_data_mnt;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    reset_fs();
    g_boot_di = 1;
    g_fs[9].vn.mnt = &g_bind_mnt;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=1 rc=1 rb=none urc=0");

    /* 7. Mount failure records stage=2 and error cleanly without claiming rollback. */
    reset_fs();
    g_boot_di = 1;
    g_bind_rc = EACCES;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 0 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=2 rc=13 rb=none urc=0");

    /* 8. Post-mount probe failure rollback & explicit status separation: */
    /* 8a. Probe sees non-bindfs mount -> EPERM, unmounts di_point, verifies stock -> rb=stock urc=0. */
    reset_fs();
    g_boot_di = 1;
    g_bind_updates_verify = false;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && !g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_live_refs == 0);
    assert(g_fs[9].vn.mnt == &g_sys_mnt && g_fs[10].vn.mnt == &g_sys_mnt && g_fs[10].present);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock urc=0");

    /* 8b. Probe sees zero fileid -> EPERM, unmounts di_point, verifies stock -> rb=stock urc=0. */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && !g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock urc=0");

    /* 8c. Post-bind vnode_lookup(di_verify) fails (ENOENT) -> unmounts + verifies stock -> rb=stock urc=0. */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_present = false;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && !g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=2 rb=stock urc=0");

    /* 8d. Single transient EBUSY escalates once to MNT_NOFOLLOW|MNT_FORCE, then verifies stock -> rb=stock urc=0. */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_unmount_busy_once = 1;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 2 && !g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_unmount_flags_history[1] == (MNT_NOFOLLOW | MNT_FORCE));
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock urc=0");

    /* 8e. Persistent EBUSY on BOTH MNT_NOFOLLOW and MNT_FORCE -> MUST report rb=unmount_failed urc=16 (NEVER rb=stock). */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_unmount_rc = EBUSY;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 2 && g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_unmount_flags_history[1] == (MNT_NOFOLLOW | MNT_FORCE));
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=unmount_failed urc=16");

    /* 8f. Non-EBUSY unmount error (EIO / EPERM) -> 1 attempt only (no MNT_FORCE retry), rb=unmount_failed urc=<err>. */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_unmount_rc = EIO;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && g_bind_mounted);
    assert(g_unmount_flags_history[0] == MNT_NOFOLLOW);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=unmount_failed urc=5");

    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_unmount_rc = EPERM;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && g_bind_mounted);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=unmount_failed urc=1");

    /* 8g. Unmount returns 0, but post-unmount stock verification FAILS -> MUST report rb=stock_verify_failed (NEVER rb=stock). */
    /* 8g-1. Mount point still reports bindfs after unmount -> EPERM */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_unmount_restores_stock = false;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock_verify_failed urc=1");

    /* 8g-2. Stock MenuBarAgent binary missing after unmount -> ENOENT */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_stock_after_unmount_present = false;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 1 && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock_verify_failed urc=2");

    /* 8g-3. Stock MenuBarAgent binary non-executable / zero-size / wrong mount -> EPERM */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_stock_after_unmount_mode = 0644;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock_verify_failed urc=1");

    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_stock_after_unmount_size = 0;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock_verify_failed urc=1");

    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_stock_after_unmount_exe_mnt = &g_data_mnt;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=stock_verify_failed urc=1");

    /* 8h. copyout failure during rollback unmount -> 0 unmount syscalls, rb=unmount_failed urc=14 (EFAULT). */
    reset_fs();
    g_boot_di = 1;
    g_bind_verify_fileid = 0;
    g_copyout_rc = EFAULT;
    gaokun_dynamic_island_prepare(NULL, 0, &g_data_mnt);
    assert(g_bind_calls == 1 && g_unmount_calls == 0 && g_bind_mounted && g_live_refs == 0);
    check_sysctl("GK3DI on=1 stage=3 rc=1 rb=unmount_failed urc=14");

    puts("PASS dynamic_island_overlay_c_host (ASan/UBSan)");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "di_overlay_host.c"
            exe = Path(td) / "di_overlay_host"
            src.write_text(harness)
            subprocess.run(
                [
                    "clang", "-std=c11", "-O1", "-g",
                    "-Wall", "-Wextra", "-Werror", "-Wconversion", "-Wsign-compare",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(src), "-o", str(exe),
                ],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
