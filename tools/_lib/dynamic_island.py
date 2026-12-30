# SPDX-License-Identifier: BSD-2-Clause-Patent
"""On-demand Dynamic Island builder and TrustCache v2 helpers for Gaokun3 (26C62).

Patches the 97 verified arm64e instructions (zero code caves) in Apple's
macOS 27.3 (26C62) MenuBarAgent binary for v6 on-demand Dynamic Island:
  - Omits the idle black sensor shield (Group A)
  - Collapses the inert primary pill in-place to a non-singular 8x8 capsule
    (R=4.0) centered at (midX-4, topY) with contentContainerSize=(8,8),
    avoiding both R=0 sharp-box artifacts, 2R>h vesica-piscis pinching, and
    0/W singular affine transforms (Group B)
  - Collapses the inert exclusion frame to (midX, y, 0, h) (Group C1), routes
    inert/NaN primaryRect (width <= 16.0) back to zero-width inertFrame while
    storing active primaryRect (> 16.0) without formUnion(inertFrame) (Group C2),
    and keeps CenterHUD exclusion phase in .zones(1) across transient alerts and
    expanded Live Activities (Group C3)
  - Emits .fixed(currentFrame) (tag=0) when active (width > 16.0) so menu bar
    items compact and push aside cleanly, and emits canonical
    Optional<ExclusionArea>.none (0xff) when tag==0xfe or width <= 16.0 or NaN
    so the 8x8 inert target never creates a dead-center exclusion wall (Group D)
  - Hides mitosisContainer when !isMitosisEnabled (Group E) and animates
    softwareView opacity to (containerGeometry.size.width > 16.0) ? 1.0 : 0.0
    during ToInert using containerSpring (Group F) so the 8x8 inert target
    fades cleanly to 0.0 while every active pill (>= 34 pt) stays 1.0
  - Forces software background mode (supportsGainMap=false), skips gainMapView
    creation/updates, no-ops SkyLight GainMap window overrides, and clamps
    _kCAFilterInputMaxHeadroom to 1.0 (Group G) — eliminating both the unfaded
    CAGainMapLayer and EDR headroom 1.0<->1.2 screen flicker
  - Clamps transition scale factors to >= 0.125 (NaN-safe) (Group H) and
    replaces all 6 hardcoded singular (a=0, b=0, c=0, d=1) Compact/Minimal
    FromInert/ToInert zone-model affines with non-singular a=0.125 (det >= 0.125,
    exact tx=ty=0) so CGAffineTransformInvert never logs a singular matrix (Group L)
  - Forces CenterHUDSettlingPlan onto Apple's own sensorCovering==nil .direct
    fast path (Group I) and routes SteadyStateToInert / TakeoverToInert through
    InertPrimaryPill instead of 57.8x33 sensorCoveringRect (Group J),
    eliminating the ~152 ms opaque overshoot-avoidance Keyframe 0 box
  - Critically damps Settings.disappearToInertSpring (dampingRatio 0.75 -> 1.0,
    preserving response=0.3843 s) so ToInert converges monotonically with
    0.000% undershoot (Group K)

Never embeds or tracks any Apple binary or resource.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess as sp
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

BUNDLE_ID = "com.apple.MenuBarAgent"
EXECUTABLE_REL = Path("Contents/MacOS/MenuBarAgent")
INFO_PLIST_REL = Path("Contents/Info.plist")
CODE_RESOURCES_REL = Path("Contents/_CodeSignature/CodeResources")
MODULE_NAME = "MenuBarAgent.module"
MANIFEST_NAME = "dynamic-island.json"
TRUST_NAME = "DynamicIsland.trustcache"
MANAGED_OUTPUT_ENTRIES = frozenset({"MenuBarAgent.app", MODULE_NAME, MANIFEST_NAME, "SHA256SUMS"})
TARGET_DATA_PATH = "/private/var/gaokun3/dynamic-island/MenuBarAgent.app"
SYSTEM_APP_PATH = "/System/Library/CoreServices/MenuBarAgent.app"


def staged_trust_name(base_name: str) -> str:
    """Return the per-base staged Dynamic Island trustcache filename."""
    name = Path(base_name).name
    if not name.endswith(".trustcache") or name == ".trustcache":
        raise ValueError(f"unexpected base trustcache filename: {base_name!r}")
    return f"DynamicIsland.{name}"

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64E = 2
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CS_ADHOC = 0x00000002
CS_HASHTYPE_SHA256 = 2
ARM64E_PAGE_SHIFT = 14  # 16 KiB pages on 26C62

TRUSTCACHE_V2_VERSION = 2
TRUSTCACHE_V2_HEADER_BYTES = 24
TRUSTCACHE_V2_ENTRY_BYTES = 24
TRUSTCACHE_V2_ENTRY_TAIL = bytes((CS_HASHTYPE_SHA256, 0, 0, 0))
PATCH_VERSION = 6


@dataclass(frozen=True)
class PatchSite:
    offset: int
    original: int
    patched: int
    description: str


# Verified against live 26C62 MenuBarAgent arm64e slice (8,095,072 bytes;
# file_offset == vmaddr - 0x100000000; 97 sites strictly sorted by offset,
# zero code caves):
# - Group G (0x005E78, 0x005F34, 0x1B8F10, 0x202FB8..0x202FBC, 0x26B39C; 6 sites):
#   GainMap & EDR Headroom Elimination. Forces LayoutContext.supportsGainMap = false
#   (0x202FB8 leaf fn) so zone models select backgroundMode == 4 (.software)
#   making softwareView visible (enabling Group F opacity fade); skips
#   gainMapView updater 0x1001b9250 (0x1B8F10 nop); no-ops
#   SLSTransactionSetWindowGainMapFullyOccludesContent (0x005E78 -> 0x100005ec0)
#   and SLSTransactionSetWindowSupportsNonCompositingGainMapMode (0x005F34 ->
#   0x100005f7c) via PAC-valid retab epilogues; clamps _kCAFilterInputMaxHeadroom
#   from 1.12 to 1.0 (0x26B39C).
# - Group I (0x09FBCC; 1 site): CenterHUDSettlingPlan builder (0x10009fae0).
#   NOPs b.ne so CenterHUDSettlingPlan takes Apple's own sensorCovering==nil
#   .direct fast path (0x10009fbd0 -> 0x1000a0650), eliminating the .phased
#   overshoot-avoidance Keyframe 0 (~57.8x33 pt @ y=8 pt for ~152 ms).
# - Group L (L1..L6: 0x12A75C..0x13E684; 18 sites): Non-singular Compact & Minimal
#   FromInert/ToInert zone-model affines (all 6 callers of DecomposedTransform.init
#   that hardcoded singular a=0, b=0, c=0, d=1). Collapses 2-insn zero+mov into
#   1-insn fmov d2, d0 to free a slot, loads fmov d4, #0.125, and stores q4 into
#   (a, b) only (keeping c=0, d=1, tx=ty=0 exact; det >= 0.125 > 0).
# - Group E (0x1A89E4..0x1A8AB8, 7 sites): CenterHUDMultiZoneMitosisBackgroundViewsComponent
#   (0x1001a8800). Reuses dead QA debugBackgroundVisualization branch
#   (0x1A89E8..0x1A89F8) inside existing swift_beginAccess to set
#   mitosisContainer.isHidden (+0x572) = !isMitosisEnabled (w24 == 0).
# - Group A (0x1B7BFC, 1 site): CenterHUDSensorCoveringViewComponent
#   (0x1001b7af4..0x1001b7ddc). Jumps directly to epilogue 0x1001b7dc4 after
#   initializing empty OrderedDictionary at [x22], omitting the idle black
#   sensor shield entry with zero ARC or stack leaks.
# - Group F (0x1B8BEC..0x1B8D14, 17 sites): CenterHUDStandardZoneBackgroundViewComponent
#   (0x1001b88e0). Shifts str x23/x25 up 1 slot over dead cmp w9, #1 and
#   reuses 13 dead QA debugBackgroundVisualization slots (0x1B8BF8..0x1B8C28)
#   inside existing swift_beginAccess to animate softwareView.standard.opacity
#   (+0x498..+0x4e0, 73 B Animated<Double>) to (containerGeometry.size.width > 16.0)
#   ? 1.0 : 0.0 (NaN-safe via fcsel gt; inert=8.0 <= 16.0, active >= 34.0 > 16.0)
#   using [x28+0x10..+0x50] containerSpring via memcpy stub 0x1005bfcd0.
# - Group C3 (0x1DA484, 1 site): CenterHUDExclusionAreaDeterminationComponent.update
#   (0x1001da484). NOPs tbz w28, #0x0 so phase stays .zones(1) across
#   transient alerts and expanded Live Activities (preserving balanced
#   assignWithTake/endAccess/Phase destroy at 0x1001da564).
# - Group C2 (0x1DB8F8..0x1DB90C, 6 sites): CenterHUDExclusionAreaDeterminationComponent
#   (0x1001db7bc). Compares primaryRect.size.width against 16.0; when inert/NaN
#   (<= 16.0, e.g. v5/v6 8x8 capsule), reloads zero-width inertFrame from
#   [x29, #-0xe0]; when active (> 16.0), stores primaryRect directly as
#   currentFrame without formUnion(inertFrame).
# - Group B (0x1FAB08..0x1FAB64, 9 sites; 0x1FAB54/0x1FAB58/0x1FAB5C kept stock):
#   CenterHUDInertPrimaryPill (0x1001fa940). Sets containerCornerRadius=4.0
#   (exact 8x8 capsule: never R=0 sharp box, never 2R>h vesica-piscis),
#   shifts top-center to (midX - 4.0, topY) for exact symmetry with stock
#   containerAnchorPoint=(0,0), stores non-singular containerSize=(8.0, 8.0)
#   and contentContainerSize=(8.0, 8.0) with contentContainerPosition=(0,0)
#   (scale=1.0 at idle, det >= 0.00235 on ToInert).
# - Group J (0x1FBB84; 1 site): SteadyStateToInert & TakeoverToInert target
#   selector (0x1001fbb38). NOPs b.eq so enum cases {0,1,3} route through
#   InertPrimaryPill (0x1001fa940), never 0x1001fbc78 (57.8x33 sensorCoveringRect).
# - Group H (0x200ABC..0x200AC8, 4 sites; 0x200ACC kept stock 0x1E68CC00):
#   Transition scale clamp helper (0x100200a5c; 3 callers). Floors transition
#   scale to >= 0.125 (NaN-safe via fmaxnm) so ToInert/FromInert never emit
#   singular 0x0 affine transforms (det >= 0.015625 > 0).
# - Group C1 (0x200C68..0x200C98, 13 sites): inertFrame leaf helper
#   (0x100200c64..0x100200c9c; only 2 callers: 0x1001db838 & 0x1001fa9d0),
#   preserving pacibsp/retab with zero SP delta. Returns (origX + 0.5*origW, y)
#   and (0.0, h) while preserving the menuBar y/h override when [x8+0x860] == 1.
# - Group D (0x41FA4C..0x41FA68, 0x41FAA4..0x41FAAC; 11 sites; 0x41FAB0 unchanged):
#   MenuBarSteadyStateLayoutComponent (0x10041fa38). Loads currentFrame into
#   q0/q1 (d1=width), routes tag==0xfe OR width <= 16.0 OR NaN directly to
#   canonical Optional.none (0xff) (never consulting physical-notch fallback on
#   flat-bezel gaokun3 and never creating an idle exclusion wall from the 8x8
#   inert pill), and emits .fixed(currentFrame) (tag=0, v2=v3=0) when active
#   (> 16.0) so menu bar items compact and push aside cleanly.
# - Group K (0x591C94..0x591C98; 2 sites): Settings.init (0x100591c94).
#   Critically damps Settings.disappearToInertSpring ([Settings+0x210]) from
#   dampingRatio=0.75 to 1.0 (keeping response=0.3843 s intact), eliminating
#   underdamped spring zero-crossings (0.000% undershoot).
PATCH_SITES: tuple[PatchSite, ...] = (
    # Group G — No-op SkyLight GainMap window overrides (PAC-valid retab epilogues)
    PatchSite(
        offset=0x005E78,
        original=0xF0003A68,  # adrp x8, 0x100754000
        patched=0x14000012,   # b 0x100005ec0 (epilogue)
        description="G: no-op SLSTransactionSetWindowGainMapFullyOccludesContent via retab epilogue",
    ),
    PatchSite(
        offset=0x005F34,
        original=0xF0003A68,  # adrp x8, 0x100754000
        patched=0x14000012,   # b 0x100005f7c (epilogue)
        description="G: no-op SLSTransactionSetWindowSupportsNonCompositingGainMapMode via retab epilogue",
    ),
    # Group I — Force CenterHUDSettlingPlan onto Apple's sensorCovering==nil .direct fast path
    PatchSite(
        offset=0x09FBCC,
        original=0x540000A1,  # b.ne 0x10009fbe0
        patched=0xD503201F,   # nop
        description="I: force CenterHUDSettlingPlan onto .direct fast path (eliminates .phased Keyframe 0)",
    ),
    # Group L — Non-singular scaleX=0.125, scaleY=1.0 (exact tx=ty=0) in Compact/Minimal FromInert & ToInert
    # L1: CenterHUDPrimaryCompactFromInertZoneModelComponent (leading)
    PatchSite(
        offset=0x12A75C,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L1 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x12A760,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L1 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x12A76C,
        original=0x3D82B263,  # str q3, [x19, #0xac0]
        patched=0x3D82B264,   # str q4, [x19, #0xac0]
        description="L: L1 str q4, [x19, #0xac0] (a=0.125, b=0; keep tx=ty=0)",
    ),
    # L2: CenterHUDPrimaryCompactFromInertZoneModelComponent (trailing)
    PatchSite(
        offset=0x12A994,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L2 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x12A998,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L2 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x12A99C,
        original=0x3D82B263,  # str q3, [x19, #0xac0]
        patched=0x3D82B264,   # str q4, [x19, #0xac0]
        description="L: L2 str q4, [x19, #0xac0] (a=0.125, b=0; keep tx=ty=0)",
    ),
    # L3: CenterHUDPrimaryCompactToInertZoneModelComponent (leading)
    PatchSite(
        offset=0x12D7DC,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L3 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x12D7E0,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L3 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x12D7EC,
        original=0xAD190663,  # stp q3, q1, [x19, #0x320]
        patched=0xAD190664,   # stp q4, q1, [x19, #0x320]
        description="L: L3 stp q4, q1, [x19, #0x320] (a=0.125, b=0, c=0, d=1; tx=ty=0)",
    ),
    # L4: CenterHUDPrimaryCompactToInertZoneModelComponent (trailing)
    PatchSite(
        offset=0x12DB2C,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L4 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x12DB30,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L4 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x12DB38,
        original=0x3D825A60,  # str q0, [x19, #0x960]
        patched=0x3D825A64,   # str q4, [x19, #0x960]
        description="L: L4 str q4, [x19, #0x960] (a=0.125, b=0; keep tx=ty=0)",
    ),
    # L5: CenterHUDPrimaryMinimalFromInertZoneModelComponent
    PatchSite(
        offset=0x13BC6C,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L5 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x13BC70,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L5 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x13BC7C,
        original=0x3D829263,  # str q3, [x19, #0xa40]
        patched=0x3D829264,   # str q4, [x19, #0xa40]
        description="L: L5 str q4, [x19, #0xa40] (a=0.125, b=0; keep tx=ty=0)",
    ),
    # L6: CenterHUDPrimaryMinimalToInertZoneModelComponent
    PatchSite(
        offset=0x13E674,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E604002,   # fmov d2, d0
        description="L: L6 fmov d2, d0 (copy v0[0]->v2[0] & zero v2[1], freeing slot)",
    ),
    PatchSite(
        offset=0x13E678,
        original=0x6E080402,  # mov.d v2[0], v0[0]
        patched=0x1E681004,   # fmov d4, #0.125
        description="L: L6 fmov d4, #0.125 (v4=(0.125, 0.0) non-singular (a,b))",
    ),
    PatchSite(
        offset=0x13E684,
        original=0xAD148663,  # stp q3, q1, [x19, #0x290]
        patched=0xAD148664,   # stp q4, q1, [x19, #0x290]
        description="L: L6 stp q4, q1, [x19, #0x290] (a=0.125, b=0, c=0, d=1; tx=ty=0)",
    ),
    # Group E — Hide mitosisContainer when !isMitosisEnabled (CenterHUDMultiZoneMitosisBackgroundViewsComponent)
    PatchSite(
        offset=0x1A89E4,
        original=0x36000149,  # tbz w9, #0x0, 0x1001a8a0c
        patched=0x1400000A,   # b 0x1001a8a0c
        description="E: bypass dead QA debugBackgroundVisualization branch",
    ),
    PatchSite(
        offset=0x1A89E8,
        original=0xB9005E7F,  # str wzr, [x19, #0x5c]
        patched=0x8B0802A8,   # add x8, x21, x8
        description="E: replay displaced view-model pointer calculation (x8 = x21 + x8)",
    ),
    PatchSite(
        offset=0x1A89EC,
        original=0xD0002168,  # adrp x8, 0x1005d6000
        patched=0x7100031F,   # cmp w24, #0x0
        description="E: test isMitosisEnabled (w24 == 0)",
    ),
    PatchSite(
        offset=0x1A89F0,
        original=0x3DC0B900,  # ldr q0, [x8, #0x2e0]
        patched=0x1A9F17E9,   # cset w9, eq
        description="E: compute w9 = !isMitosisEnabled",
    ),
    PatchSite(
        offset=0x1A89F4,
        original=0x3D801260,  # str q0, [x19, #0x40]
        patched=0x3915C909,   # strb w9, [x8, #0x572]
        description="E: set mitosisContainer.isHidden = !isMitosisEnabled",
    ),
    PatchSite(
        offset=0x1A89F8,
        original=0xD0002128,  # adrp x8, 0x1005ce000
        patched=0x14000031,   # b 0x1001a8abc
        description="E: return to mitosis background copy sequence at 0x1001a8abc",
    ),
    PatchSite(
        offset=0x1A8AB8,
        original=0x8B0802A8,  # add x8, x21, x8
        patched=0x17FFFFCC,   # b 0x1001a89e8
        description="E: branch into reused QA block inside swift_beginAccess to update mitosisContainer.isHidden",
    ),
    # Group A — Omit idle black sensor shield (CenterHUDSensorCoveringViewComponent)
    PatchSite(
        offset=0x1B7BFC,
        original=0xB0002BA8,  # adrp x8, 1397
        patched=0x14000072,   # b 0x1001b7dc4 (epilogue)
        description="A: omit idle black sensor shield entry from OrderedDictionary",
    ),
    # Group F — Fade softwareView opacity on ToInert using containerSpring (width > 16.0 gate)
    PatchSite(
        offset=0x1B8BEC,
        original=0x7100053F,  # cmp w9, #0x1
        patched=0xF9003677,   # str x23, [x19, #0x68]
        description="F: shift str x23 up 1 slot over dead cmp w9, #1",
    ),
    PatchSite(
        offset=0x1B8BF0,
        original=0xF9003677,  # str x23, [x19, #0x68]
        patched=0xF9002E79,   # str x25, [x19, #0x58]
        description="F: shift str x25 up 1 slot",
    ),
    PatchSite(
        offset=0x1B8BF4,
        original=0xF9002E79,  # str x25, [x19, #0x58]
        patched=0x1400000E,   # b 0x1001b8c2c
        description="F: bypass dead QA debugBackgroundVisualization branch freeing 13 slots",
    ),
    PatchSite(
        offset=0x1B8BF8,
        original=0x540001A1,  # b.ne 0x1001b8c2c
        patched=0x391246FA,   # strb w26, [x23, #0x491]
        description="F: replay displaced cornerCurve store",
    ),
    PatchSite(
        offset=0x1B8BFC,
        original=0xF940AB16,  # ldr x22, [x24, #0x150]
        patched=0xFD400780,   # ldr d0, [x28, #0x8]
        description="F: load containerGeometry.size.width into d0",
    ),
    PatchSite(
        offset=0x1B8C00,
        original=0x8B160280,  # add x0, x20, x22
        patched=0x1E661001,   # fmov d1, #16.0
        description="F: load active width threshold 16.0 (inert=8.0 <= 16.0, active >= 34.0 > 16.0)",
    ),
    PatchSite(
        offset=0x1B8C04,
        original=0x910AE261,  # add x1, x19, #0x2b8
        patched=0x1E612000,   # fcmp d0, d1
        description="F: compare containerGeometry.size.width against 16.0 (NaN-safe via fcsel gt)",
    ),
    PatchSite(
        offset=0x1B8C08,
        original=0x52800022,  # mov w2, #0x1
        patched=0x1E6E1001,   # fmov d1, #1.0
        description="F: load active opacity 1.0 into d1",
    ),
    PatchSite(
        offset=0x1B8C0C,
        original=0xD2800003,  # mov x3, #0x0
        patched=0x6F00E402,   # movi.2d v2, #0
        description="F: load inert opacity 0.0 into d2",
    ),
    PatchSite(
        offset=0x1B8C10,
        original=0x94101D14,  # bl 0x1005c0060
        patched=0x1E62CC20,   # fcsel d0, d1, d2, gt
        description="F: select opacity = (width > 16.0) ? 1.0 : 0.0 (NaN-safe)",
    ),
    PatchSite(
        offset=0x1B8C14,
        original=0x52800017,  # mov w23, #0x0
        patched=0xFD024EE0,   # str d0, [x23, #0x498]
        description="F: store softwareView.standard.opacity target value",
    ),
    PatchSite(
        offset=0x1B8C18,
        original=0x6F03F601,  # fmov.2d v1, #1.0
        patched=0x911282E0,   # add x0, x23, #0x4a0
        description="F: set memcpy dst = &softwareView.standard.opacity.animation",
    ),
    PatchSite(
        offset=0x1B8C1C,
        original=0x6F00E400,  # movi.2d v0, #0
        patched=0x91004381,   # add x1, x28, #0x10
        description="F: set memcpy src = &containerSpring",
    ),
    PatchSite(
        offset=0x1B8C20,
        original=0xAD038660,  # stp q0, q1, [x19, #0x70]
        patched=0x52800822,   # mov w2, #0x41
        description="F: set memcpy length = 65 B Animated<Double> animation payload",
    ),
    PatchSite(
        offset=0x1B8C24,
        original=0x1E6E1008,  # fmov d8, #1.0
        patched=0x94101C2B,   # bl 0x1005bfcd0 (memcpy)
        description="F: copy containerSpring into softwareView.standard.opacity animation",
    ),
    PatchSite(
        offset=0x1B8C28,
        original=0x14000018,  # b 0x1001b8c88
        patched=0x1400003C,   # b 0x1001b8d18
        description="F: return to standard zone background update at 0x1001b8d18",
    ),
    PatchSite(
        offset=0x1B8D14,
        original=0x391246FA,  # strb w26, [x23, #0x491]
        patched=0x17FFFFB9,   # b 0x1001b8bf8
        description="F: branch into 13-slot reused QA block inside swift_beginAccess to animate softwareView opacity",
    ),
    # Group G — Skip gainMapView updater (self.gainMapView stays nil, zero CAGainMapLayer)
    PatchSite(
        offset=0x1B8F10,
        original=0x940000D0,  # bl 0x1001b9250
        patched=0xD503201F,   # nop
        description="G: skip gainMapView updater so self.gainMapView stays nil",
    ),
    # Group C3 — Keep exclusion phase in .zones(1) across transient alerts & expanded states
    PatchSite(
        offset=0x1DA484,
        original=0x360002BC,  # tbz w28, #0x0, 0x1001da4d8
        patched=0xD503201F,   # nop
        description="C3: keep CenterHUDExclusionAreaDeterminationComponent.phase in .zones(1)",
    ),
    # Group C2 — Inert width <= 16.0 -> zero-width inertFrame; active > 16.0 -> primaryRect without formUnion
    PatchSite(
        offset=0x1DB8F8,
        original=0xAD790BA3,  # ldp q3, q2, [x29, #-0xe0]
        patched=0x1E661002,   # fmov d2, #16.0
        description="C2: fmov d2, #16.0 (inert threshold: 8.0 <= 16.0 < active >= 34.0)",
    ),
    PatchSite(
        offset=0x1DB8FC,
        original=0xAD3A0FA2,  # stp q2, q3, [x29, #-0xc0]
        patched=0x1E622020,   # fcmp d1, d2
        description="C2: fcmp d1, d2 (compare primaryRect.size.width vs 16.0; NaN -> !gt)",
    ),
    PatchSite(
        offset=0x1DB900,
        original=0xD10303B4,  # sub x20, x29, #0xc0
        patched=0x5400004C,   # b.gt 0x1001db908
        description="C2: b.gt 0x1001db908 (active width > 16.0: keep primaryRect)",
    ),
    PatchSite(
        offset=0x1DB904,
        original=0x940F825B,  # bl 0x1005bc270 (formUnion)
        patched=0xAD7903A1,   # ldp q1, q0, [x29, #-0xe0]
        description="C2: ldp q1, q0, [x29, #-0xe0] (inert/NaN: load inert.size, inert.origin)",
    ),
    PatchSite(
        offset=0x1DB908,
        original=0xAD7A0BA0,  # ldp q0, q2, [x29, #-0xc0]
        patched=0xAD3807A0,   # stp q0, q1, [x29, #-0x100]
        description="C2: stp q0, q1, [x29, #-0x100] (store currentFrame=(origin,size))",
    ),
    PatchSite(
        offset=0x1DB90C,
        original=0xAD380BA0,  # stp q0, q2, [x29, #-0x100]
        patched=0xD503201F,   # nop
        description="C2: nop (fall through to adjunct check at 0x1001db910)",
    ),
    # Group B — Non-singular 8x8 R=4.0 inert capsule centered at (midX - 4.0, topY)
    PatchSite(
        offset=0x1FAB08,
        original=0x1E604D88,  # fmul d8, d12, d0
        patched=0x1E621008,   # fmov d8, #4.0
        description="B: set inert containerCornerRadius = 4.0 (exact 8x8 capsule, never R=0 or 2R>h)",
    ),
    PatchSite(
        offset=0x1FAB0C,
        original=0x6F00E400,  # movi.2d v0, #0
        patched=0x1E6C1000,   # fmov d0, #0.5
        description="B: anchor inert pill position at top-center (0.5, 0.0)",
    ),
    PatchSite(
        offset=0x1FAB18,
        original=0x3D8007E0,  # str q0, [sp, #0x10]
        patched=0x1E621004,   # fmov d4, #4.0
        description="B: load (4.0, 0.0) half-width offset into v4",
    ),
    PatchSite(
        offset=0x1FAB1C,
        original=0x6F00E400,  # movi.2d v0, #0
        patched=0x4EE4D400,   # fsub.2d v0, v0, v4
        description="B: shift top-center to (midX - 4.0, topY) matching stock anchorPoint=(0,0)",
    ),
    PatchSite(
        offset=0x1FAB20,
        original=0x3DC00BE1,  # ldr q1, [sp, #0x20]
        patched=0x14000009,   # b 0x1001fab44
        description="B: skip unused contentContainerRect leaf calls preserving q0",
    ),
    PatchSite(
        offset=0x1FAB4C,
        original=0xAD4093E2,  # ldp q2, q4, [sp, #0x10]
        patched=0x6F01F403,   # fmov.2d v3, #8.0
        description="B: set non-singular containerSize = (8.0, 8.0)",
    ),
    PatchSite(
        offset=0x1FAB50,
        original=0xAD000A64,  # stp q4, q2, [x19]
        patched=0xAD000263,   # stp q3, q0, [x19]
        description="B: store containerSize=(8,8) and containerPosition=(midX-4, topY)",
    ),
    PatchSite(
        offset=0x1FAB60,
        original=0x3DC003E3,  # ldr q3, [sp]
        patched=0xD503201F,   # nop
        description="B: keep q3=(8,8) for contentContainerSize (scale=1.0 at idle, det>=0.00235 on ToInert)",
    ),
    PatchSite(
        offset=0x1FAB64,
        original=0xAD020263,  # stp q3, q0, [x19, #0x40]
        patched=0xAD020A63,   # stp q3, q2, [x19, #0x40]
        description="B: store contentContainerSize=(8,8) and contentContainerPosition=(0,0)",
    ),
    # Group J — Route SteadyStateToInert & TakeoverToInert through InertPrimaryPill
    PatchSite(
        offset=0x1FBB84,
        original=0x540000E0,  # b.eq 0x1001fbba0
        patched=0xD503201F,   # nop
        description="J: route SteadyStateToInert & TakeoverToInert through InertPrimaryPill instead of 57.8x33 sensorCoveringRect",
    ),
    # Group H — Non-singular transition scale clamp >= 0.125 (0x100200a5c; 0x200ACC stock fcsel kept)
    PatchSite(
        offset=0x200ABC,
        original=0x1E682000,  # fcmp d0, d8
        patched=0x1E681002,   # fmov d2, #0.125
        description="H: load non-singular transition scale floor 0.125 into d2",
    ),
    PatchSite(
        offset=0x200AC0,
        original=0x6F00E402,  # movi.2d v2, #0
        patched=0x1E626908,   # fmaxnm d8, d8, d2
        description="H: floor upper scale d8 >= 0.125 (NaN-safe, det >= 0.015625 > 0)",
    ),
    PatchSite(
        offset=0x200AC4,
        original=0x1E624404,  # fccmp d0, d2, #0x4, mi
        patched=0x1E682000,   # fcmp d0, d8
        description="H: compare candidate scale d0 against floored d8",
    ),
    PatchSite(
        offset=0x200AC8,
        original=0x1E62C424,  # fccmp d1, d2, #0x4, gt
        patched=0x1E624404,   # fccmp d0, d2, #0x4, mi
        description="H: keep 0.125 < d0 < d8 and return >= 0.125 via unchanged fcsel at 0x200ACC",
    ),
    # Group C1 — Collapse inertFrame to (midX, y, 0, h) (0x100200c64 leaf helper)
    PatchSite(
        offset=0x200C68,
        original=0xA9BF7BFD,  # stp x29, x30, [sp, #-0x10]!
        patched=0xAD438680,   # ldp q0, q1, [x20, #0x70]
        description="C1: load base inertFrame (origin, size) into q0, q1",
    ),
    PatchSite(
        offset=0x200C6C,
        original=0x910003FD,  # mov x29, sp
        patched=0xF9407A88,   # ldr x8, [x20, #0xf0]
        description="C1: load menuBar override state pointer",
    ),
    PatchSite(
        offset=0x200C70,
        original=0xAD438680,  # ldp q0, q1, [x20, #0x70]
        patched=0x39618108,   # ldrb w8, [x8, #0x860]
        description="C1: load menuBar override flag",
    ),
    PatchSite(
        offset=0x200C74,
        original=0xF9407A88,  # ldr x8, [x20, #0xf0]
        patched=0x7100051F,   # cmp w8, #0x1
        description="C1: test menuBar override flag == 1",
    ),
    PatchSite(
        offset=0x200C78,
        original=0x39618108,  # ldrb w8, [x8, #0x860]
        patched=0x540000A1,   # b.ne 0x100200c8c
        description="C1: skip menuBar y/h override when flag != 1",
    ),
    PatchSite(
        offset=0x200C7C,
        original=0x7100051F,  # cmp w8, #0x1
        patched=0xFD402E82,   # ldr d2, [x20, #0x58]
        description="C1: load menuBar origin.y into d2",
    ),
    PatchSite(
        offset=0x200C80,
        original=0x540000C1,  # b.ne 0x100200c98
        patched=0x6E180440,   # mov.d v0[1], v2[0]
        description="C1: apply menuBar origin.y to inertFrame",
    ),
    PatchSite(
        offset=0x200C84,
        original=0x91016288,  # add x8, x20, #0x58
        patched=0xFD403682,   # ldr d2, [x20, #0x68]
        description="C1: load menuBar size.height into d2",
    ),
    PatchSite(
        offset=0x200C88,
        original=0x4D408500,  # ld1.d { v0 }[1], [x8]
        patched=0x6E180441,   # mov.d v1[1], v2[0]
        description="C1: apply menuBar size.height to inertFrame",
    ),
    PatchSite(
        offset=0x200C8C,
        original=0x9101A288,  # add x8, x20, #0x68
        patched=0x1E6C1002,   # fmov d2, #0.5
        description="C1: set v2 = (0.5, 0.0) for midX calculation",
    ),
    PatchSite(
        offset=0x200C90,
        original=0x4D408501,  # ld1.d { v1 }[1], [x8]
        patched=0x4E62CC20,   # fmla.2d v0, v1, v2
        description="C1: compute inertFrame origin = (origX + 0.5*origW, y)",
    ),
    PatchSite(
        offset=0x200C94,
        original=0x940EED73,  # bl 0x1005bc260
        patched=0x4E081FE1,   # mov.d v1[0], xzr
        description="C1: collapse inertFrame size.width to 0.0 -> (0.0, h)",
    ),
    PatchSite(
        offset=0x200C98,
        original=0xA8C17BFD,  # ldp x29, x30, [sp], #0x10
        patched=0xD503201F,   # nop
        description="C1: pad leaf helper before unchanged retab",
    ),
    # Group G — Force LayoutContext.supportsGainMap = false (leaf fn, no PAC)
    PatchSite(
        offset=0x202FB8,
        original=0x39478808,  # ldrb w8, [x0, #0x1e2]
        patched=0x52800000,   # mov w0, #0
        description="G: force LayoutContext.supportsGainMap = false (selects software backgroundMode == 4)",
    ),
    PatchSite(
        offset=0x202FBC,
        original=0x340000A8,  # cbz w8, 0x100202fd0
        patched=0xD65F03C0,   # ret
        description="G: return false immediately from LayoutContext.supportsGainMap",
    ),
    # Group G — Clamp _kCAFilterInputMaxHeadroom 1.12 -> 1.0 in _kCAFilterGlassBackground
    PatchSite(
        offset=0x26B39C,
        original=0xFD419900,  # ldr d0, [x8, #0x330] (1.12)
        patched=0x1E6E1000,   # fmov d0, #1.0
        description="G: clamp _kCAFilterInputMaxHeadroom from 1.12 to 1.0 to prevent EDR ramps",
    ),
    # Group D — Emit .fixed(currentFrame) (tag=0) when active (> 16.0), Optional.none (0xff) when tag==0xfe or <= 16.0 or NaN
    PatchSite(
        offset=0x41FA4C,
        original=0xAD400400,  # ldp q0, q1, [x0]
        patched=0xAD410400,   # ldp q0, q1, [x0, #0x20]
        description="D: load currentFrame into q0 (origin) and q1 (size; d1=width)",
    ),
    PatchSite(
        offset=0x41FA50,
        original=0xAD108261,  # stp q1, q0, [x19, #0x210]
        patched=0x3941A008,   # ldrb w8, [x0, #0x68]
        description="D: inline Optional<AnimatedCenterHUDExclusionArea> tag load",
    ),
    PatchSite(
        offset=0x41FA54,
        original=0xAD410400,  # ldp q0, q1, [x0, #0x20]
        patched=0x7103F91F,   # cmp w8, #0xfe
        description="D: compare exclusion tag against 0xfe (.none)",
    ),
    PatchSite(
        offset=0x41FA58,
        original=0xAD0F8261,  # stp q1, q0, [x19, #0x1f0]
        patched=0x540002E0,   # b.eq 0x10041fab4
        description="D: branch to Optional.none (0xff) when tag == 0xfe (no physical notch)",
    ),
    PatchSite(
        offset=0x41FA5C,
        original=0x97FF788E,  # bl 0x1003fdc94
        patched=0x1E661002,   # fmov d2, #16.0
        description="D: load defense-in-depth active width threshold 16.0 matching C2 & F",
    ),
    PatchSite(
        offset=0x41FA60,
        original=0x7100041F,  # cmp w0, #0x1
        patched=0x1E622020,   # fcmp d1, d2
        description="D: compare currentFrame.size.width against 16.0 (NaN -> le)",
    ),
    PatchSite(
        offset=0x41FA64,
        original=0x54000201,  # b.ne 0x10041faa4
        patched=0x5400028D,   # b.le 0x10041fab4
        description="D: emit canonical Optional.none (0xff) when width <= 16.0 or NaN",
    ),
    PatchSite(
        offset=0x41FA68,
        original=0x910AC276,  # add x22, x19, #0x2b0
        patched=0x1400000F,   # b 0x10041faa4
        description="D: branch to .fixed(currentFrame) emission when active width > 16.0",
    ),
    PatchSite(
        offset=0x41FAA4,
        original=0x52800029,  # mov w9, #0x1
        patched=0x52800009,   # mov w9, #0x0
        description="D: emit .fixed exclusion tag (0) to enable menu bar compaction and push-aside",
    ),
    PatchSite(
        offset=0x41FAA8,
        original=0xAD508261,  # ldp q1, q0, [x19, #0x210]
        patched=0x6F00E402,   # movi.2d v2, #0
        description="D: zero unused q2 payload for .fixed(currentFrame)",
    ),
    PatchSite(
        offset=0x41FAAC,
        original=0xAD4F8A63,  # ldp q3, q2, [x19, #0x1f0]
        patched=0x6F00E403,   # movi.2d v3, #0
        description="D: zero unused q3 payload before unchanged b 0x10041fac8 at 0x41FAB0",
    ),
    # Group K — Critically damp disappearToInertSpring (dampingRatio 0.75 -> 1.0, response=0.3843 s intact)
    PatchSite(
        offset=0x591C94,
        original=0xB000024A,  # adrp x10, ...
        patched=0x6F00E403,   # movi.2d v3, #0
        description="K: zero v3 before setting critically damped spring dampingRatio (x10 dead, overwritten at 0x591CA0)",
    ),
    PatchSite(
        offset=0x591C98,
        original=0x3DC10543,  # ldr q3, [x10, #0x410]
        patched=0x1E6E1003,   # fmov d3, #1.0
        description="K: critically damp Settings.disappearToInertSpring dampingRatio=1.0 (0.000% undershoot)",
    ),
)

MIN_ARM64E_OFFSET = max(site.offset for site in PATCH_SITES) + 4


def _validate_thin_arm64e_header(slice_bytes: bytes) -> None:
    if len(slice_bytes) < 32:
        raise ValueError("Mach-O slice truncated (< 32 bytes)")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds = struct.unpack_from("<6I", slice_bytes, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"expected 64-bit little-endian Mach-O (0x{MH_MAGIC_64:08x}), got 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64 or (cpusubtype & CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E:
        raise ValueError(
            f"expected arm64e (cputype=0x{CPU_TYPE_ARM64:x}, subtype={CPU_SUBTYPE_ARM64E}), "
            f"got cputype=0x{cputype:x}, subtype=0x{cpusubtype:x}"
        )
    if filetype != 2:  # MH_EXECUTE
        raise ValueError(f"expected MH_EXECUTE (2), got filetype={filetype}")
    if 32 + sizeofcmds > len(slice_bytes) or ncmds > sizeofcmds // 8:
        raise ValueError("Mach-O load commands exceed slice bounds")


def extract_arm64e_slice(data: bytes) -> tuple[bytes, str]:
    """Return the thin arm64e Mach-O slice from a universal or thin executable.

    Explicitly selects cpusubtype == 2 (arm64e) and ignores arm64e.x1
    (cpusubtype == 12), matching SC8280XP hardware execution.
    """
    if len(data) < 32:
        raise ValueError("input binary truncated (< 32 bytes)")
    be_magic = struct.unpack_from(">I", data, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 32:
            raise ValueError(f"unexpected fat architecture count: {nfat}")
        entry_fmt = ">IIIII" if be_magic == FAT_MAGIC else ">IIQQII"
        entry_size = struct.calcsize(entry_fmt)
        if 8 + nfat * entry_size > len(data):
            raise ValueError("truncated fat header")
        matches: list[bytes] = []
        for idx in range(nfat):
            fields = struct.unpack_from(entry_fmt, data, 8 + idx * entry_size)
            cputype, cpusubtype, offset, size = fields[0], fields[1], fields[2], fields[3]
            if offset < 8 + nfat * entry_size or size < 32 or offset + size > len(data):
                raise ValueError(f"fat slice {idx} out of bounds (offset={offset}, size={size})")
            if cputype == CPU_TYPE_ARM64 and (cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E:
                matches.append(data[offset : offset + size])
        if len(matches) != 1:
            raise ValueError(f"expected exactly 1 arm64e slice in universal binary, found {len(matches)}")
        _validate_thin_arm64e_header(matches[0])
        return matches[0], "fat64" if be_magic == FAT_MAGIC_64 else "fat32"

    _validate_thin_arm64e_header(data)
    return data, "thin"


def patch_arm64e_binary(arm64e_bytes: bytes) -> bytes:
    """Validate all 97 original 26C62 instructions and return patched arm64e bytes."""
    _validate_thin_arm64e_header(arm64e_bytes)
    if len(arm64e_bytes) < MIN_ARM64E_OFFSET:
        raise ValueError(
            f"arm64e slice too small ({len(arm64e_bytes)} B < required {MIN_ARM64E_OFFSET} B)"
        )

    mismatches: list[str] = []
    already_patched = 0
    for site in PATCH_SITES:
        got = struct.unpack_from("<I", arm64e_bytes, site.offset)[0]
        if got != site.original:
            if got == site.patched:
                already_patched += 1
            mismatches.append(
                f"0x{site.offset:x}: got 0x{got:08X}, expected 0x{site.original:08X} ({site.description})"
            )
    if mismatches:
        if already_patched == len(PATCH_SITES):
            raise ValueError("input arm64e binary is already patched")
        raise ValueError("unsupported MenuBarAgent binary (opcode mismatch): " + "; ".join(mismatches))

    out = bytearray(arm64e_bytes)
    for site in PATCH_SITES:
        struct.pack_into("<I", out, site.offset, site.patched)
    verify_patched_instructions(bytes(out))
    return bytes(out)


def verify_patched_instructions(arm64e_bytes: bytes) -> None:
    """Confirm all 97 patched instructions are present at their exact offsets."""
    _validate_thin_arm64e_header(arm64e_bytes)
    if len(arm64e_bytes) < MIN_ARM64E_OFFSET:
        raise ValueError("patched arm64e slice truncated")
    for site in PATCH_SITES:
        got = struct.unpack_from("<I", arm64e_bytes, site.offset)[0]
        if got != site.patched:
            raise ValueError(
                f"patched opcode mismatch at 0x{site.offset:x}: got 0x{got:08X}, expected 0x{site.patched:08X}"
            )


def parse_codesign_superblob(macho: bytes) -> dict:
    """Parse LC_CODE_SIGNATURE from a thin arm64e Mach-O and compute its SHA-256 CDHash."""
    _validate_thin_arm64e_header(macho)
    _, _, _, _, ncmds, sizeofcmds = struct.unpack_from("<6I", macho, 0)
    pos = 32
    end = 32 + sizeofcmds
    cs_off = cs_size = 0
    for _ in range(ncmds):
        if pos + 8 > end:
            raise ValueError("truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", macho, pos)
        if cmdsize < 8 or cmdsize % 8 != 0 or pos + cmdsize > end:
            raise ValueError("invalid Mach-O load command size")
        if cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16 or cs_size != 0:
                raise ValueError("invalid or duplicate LC_CODE_SIGNATURE")
            cs_off, cs_size = struct.unpack_from("<II", macho, pos + 8)
        pos += cmdsize
    if cs_size == 0 or cs_off + cs_size > len(macho):
        raise ValueError("missing or out-of-bounds LC_CODE_SIGNATURE")

    sb = macho[cs_off : cs_off + cs_size]
    if len(sb) < 12:
        raise ValueError("truncated code signature superblob")
    sb_magic, sb_len, sb_count = struct.unpack_from(">III", sb, 0)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE or sb_len > len(sb) or 12 + sb_count * 8 > sb_len:
        raise ValueError("invalid code signature superblob header")

    cd_info = None
    has_entitlements = False
    has_der_entitlements = False
    for idx in range(sb_count):
        slot_type, blob_off = struct.unpack_from(">II", sb, 12 + idx * 8)
        if blob_off + 8 > sb_len:
            raise ValueError("code signature blob offset out of bounds")
        bmagic, blen = struct.unpack_from(">II", sb, blob_off)
        if blen < 8 or blob_off + blen > sb_len:
            raise ValueError("code signature blob length out of bounds")
        if slot_type == CSSLOT_CODEDIRECTORY and bmagic == CSMAGIC_CODEDIRECTORY:
            cd_bytes = sb[blob_off : blob_off + blen]
            if len(cd_bytes) < 44:
                raise ValueError("truncated CodeDirectory")
            ver, flags, _, _, _, _, _, hsize, htype, plat, pshift = struct.unpack_from(
                ">IIIIIIIBBBB", cd_bytes, 8
            )
            if htype != CS_HASHTYPE_SHA256 or hsize != 32:
                raise ValueError(f"expected SHA-256 CodeDirectory (type=2, size=32), got ({htype}, {hsize})")
            cd_info = {
                "version": ver,
                "flags": flags,
                "platform": plat,
                "page_shift": pshift,
                "page_size": 1 << pshift,
                "cdhash": hashlib.sha256(cd_bytes).hexdigest()[:40],
                "cdhash_full": hashlib.sha256(cd_bytes).hexdigest(),
            }
        elif slot_type == CSSLOT_ENTITLEMENTS:
            has_entitlements = True
        elif slot_type == CSSLOT_DER_ENTITLEMENTS:
            has_der_entitlements = True

    if cd_info is None:
        raise ValueError("missing SHA-256 CodeDirectory in LC_CODE_SIGNATURE")
    cd_info["has_entitlements"] = has_entitlements
    cd_info["has_der_entitlements"] = has_der_entitlements
    return cd_info


def build_trust_module(cdhashes: Iterable[str]) -> bytes:
    """Build one TrustCache v2 module matching UniXNU scripts/trust-append-module.py."""
    raw_hashes: set[bytes] = set()
    for item in cdhashes:
        if not isinstance(item, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", item):
            raise ValueError(f"invalid 20-byte hex CDHash: {item!r}")
        raw_hashes.add(bytes.fromhex(item.lower()))
    if not raw_hashes:
        raise ValueError("at least one CDHash is required")
    ordered = sorted(raw_hashes)
    ident = uuid.uuid5(uuid.NAMESPACE_URL, "org.unixnu.owner:" + "".join(h.hex() for h in ordered)).bytes
    header = struct.pack("<I16sI", TRUSTCACHE_V2_VERSION, ident, len(ordered))
    body = b"".join(h + TRUSTCACHE_V2_ENTRY_TAIL for h in ordered)
    return header + body


def parse_trust_module(blob: bytes) -> tuple[bytes, list[str]]:
    """Validate a standalone TrustCache v2 module and return (uuid_bytes, cdhashes)."""
    if len(blob) < TRUSTCACHE_V2_HEADER_BYTES + TRUSTCACHE_V2_ENTRY_BYTES:
        raise ValueError("TrustCache v2 module too short")
    if (len(blob) - TRUSTCACHE_V2_HEADER_BYTES) % TRUSTCACHE_V2_ENTRY_BYTES != 0:
        raise ValueError("TrustCache v2 module length is not aligned to 24-byte entries")
    version, mod_uuid, count = struct.unpack_from("<I16sI", blob, 0)
    if version != TRUSTCACHE_V2_VERSION:
        raise ValueError(f"expected TrustCache v2 (version=2), got version={version}")
    if mod_uuid == bytes(16):
        raise ValueError("TrustCache v2 module UUID must be non-zero")
    expected_len = TRUSTCACHE_V2_HEADER_BYTES + count * TRUSTCACHE_V2_ENTRY_BYTES
    if count == 0 or len(blob) != expected_len:
        raise ValueError(f"TrustCache v2 entry count mismatch (count={count}, bytes={len(blob)})")
    prev: bytes | None = None
    hashes: list[str] = []
    for idx in range(count):
        off = TRUSTCACHE_V2_HEADER_BYTES + idx * TRUSTCACHE_V2_ENTRY_BYTES
        entry = blob[off : off + TRUSTCACHE_V2_ENTRY_BYTES]
        digest_bytes, tail = entry[:20], entry[20:]
        if tail != TRUSTCACHE_V2_ENTRY_TAIL:
            raise ValueError(f"unexpected TrustCache v2 entry tail at {idx}: {list(tail)}")
        if prev is not None and digest_bytes <= prev:
            raise ValueError("TrustCache v2 entries must be strictly sorted and unique")
        prev = digest_bytes
        hashes.append(digest_bytes.hex())
    return mod_uuid, hashes


def parse_trustcache_bundle(blob: bytes) -> list[bytes]:
    """Split a UniXNU .trustcache bundle into its raw module byte slices."""
    if len(blob) < 8:
        raise ValueError("trustcache bundle truncated")
    (count,) = struct.unpack_from("<I", blob, 0)
    if count == 0 or 4 * (count + 1) > len(blob):
        raise ValueError(f"invalid trustcache module count: {count}")
    offsets = [*struct.unpack_from(f"<{count}I", blob, 4), len(blob)]
    if offsets[0] != 4 * (count + 1) or offsets != sorted(set(offsets)) or offsets[-1] > len(blob):
        raise ValueError("bad trustcache module offsets")
    return [blob[a:b] for a, b in itertools.pairwise(offsets)]


def append_module_to_trustcache(base_blob: bytes, module_blob: bytes) -> bytes:
    """Append a validated TrustCache v2 module without modifying existing modules."""
    mod_uuid, _ = parse_trust_module(module_blob)
    existing = parse_trustcache_bundle(base_blob)
    for idx, mod in enumerate(existing):
        if len(mod) >= TRUSTCACHE_V2_HEADER_BYTES and mod[4:20] == mod_uuid:
            raise ValueError(f"trustcache already contains module UUID at index {idx}")
    combined = [*existing, module_blob]
    cursor = 4 * (len(combined) + 1)
    offsets: list[int] = []
    for mod in combined:
        offsets.append(cursor)
        cursor += len(mod)
    return struct.pack(f"<{len(combined) + 1}I", len(combined), *offsets) + b"".join(combined)


def resolve_module_path(path: Path) -> Path:
    """Accept either a MenuBarAgent.module file or a directory containing it."""
    p = Path(path).expanduser()
    if p.is_dir():
        p = p / MODULE_NAME
    if not p.is_file():
        raise FileNotFoundError(f"Dynamic Island trust module not found: {p}")
    return p


def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _extract_entitlements(bundle_or_bin: Path) -> dict:
    raw = sp.check_output(
        ["codesign", "-d", "--entitlements", ":-", str(bundle_or_bin)],
        stderr=sp.DEVNULL,
    )
    if not raw.strip():
        raise ValueError(f"no entitlements found in {bundle_or_bin}")
    ent = plistlib.loads(raw)
    if not isinstance(ent, dict) or not ent:
        raise ValueError(f"invalid entitlements dictionary in {bundle_or_bin}")
    return ent


def _copy_app_bundle(src_app: Path, dst_app: Path) -> None:
    """Copy an .app bundle without copying SIP/BSD file flags (e.g. SF_RESTRICTED)."""
    for root, dirs, files in os.walk(src_app):
        rel = Path(root).relative_to(src_app)
        dst_root = dst_app / rel
        dst_root.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            sp_d = Path(root) / d
            dp_d = dst_root / d
            if sp_d.is_symlink():
                os.symlink(os.readlink(sp_d), dp_d)
            else:
                dp_d.mkdir(exist_ok=True)
        for f in files:
            sp_f = Path(root) / f
            dp_f = dst_root / f
            if sp_f.is_symlink():
                os.symlink(os.readlink(sp_f), dp_f)
            else:
                shutil.copyfile(sp_f, dp_f)
                os.chmod(dp_f, stat.S_IMODE(sp_f.stat().st_mode))


def _normalize_bundle_permissions(app_dir: Path, exe_path: Path) -> None:
    """Ensure deterministic non-group/world-writable permissions matching kernel checks."""
    exe_resolved = exe_path.resolve()
    for root, dirs, files in os.walk(app_dir):
        root_p = Path(root)
        os.chmod(root_p, 0o755)
        for d in dirs:
            p = root_p / d
            if not p.is_symlink():
                os.chmod(p, 0o755)
        for f in files:
            p = root_p / f
            if p.is_symlink():
                continue
            mode = p.stat().st_mode
            if p.resolve() == exe_resolved or (mode & stat.S_IXUSR):
                os.chmod(p, 0o755)
            else:
                os.chmod(p, 0o644)


def _validate_existing_output_dir(out_dir: Path) -> None:
    """Refuse symlinks, non-directories, and non-empty unmanaged directories."""
    if out_dir.is_symlink():
        raise ValueError(f"output directory must not be a symlink: {out_dir}")
    if not out_dir.exists():
        return
    if not out_dir.is_dir():
        raise ValueError(f"output path exists and is not a directory: {out_dir}")
    entries = list(out_dir.iterdir())
    if not entries:
        return
    entry_names = {entry.name for entry in entries}
    unexpected = sorted(entry_names - MANAGED_OUTPUT_ENTRIES)
    if unexpected:
        raise ValueError(
            f"refusing to overwrite non-empty unmanaged output directory {out_dir} "
            f"(unexpected entries: {', '.join(unexpected)})"
        )
    for entry in entries:
        if entry.is_symlink():
            raise ValueError(f"refusing to overwrite output directory containing symlink entry: {entry}")
    manifest_path = out_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise ValueError(
            f"refusing to overwrite non-empty output directory {out_dir} missing {MANIFEST_NAME}"
        )
    try:
        existing_manifest = json.loads(manifest_path.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"refusing to overwrite output directory {out_dir} with unreadable {MANIFEST_NAME}: {exc}"
        ) from exc
    if not isinstance(existing_manifest, dict) or existing_manifest.get("bundle_id") != BUNDLE_ID:
        raise ValueError(
            f"refusing to overwrite output directory {out_dir} with foreign {MANIFEST_NAME}"
        )


def _resolve_safe_output_dir(src: Path, output_dir: Path) -> Path:
    """Resolve output_dir's parent without dereferencing a symlink at output_dir itself."""
    raw_out = Path(output_dir).expanduser()
    if raw_out.is_symlink():
        raise ValueError(f"output directory must not be a symlink: {raw_out}")
    if raw_out.name in ("", ".", ".."):
        out_dir = raw_out.resolve()
    else:
        out_dir = raw_out.parent.resolve() / raw_out.name
    if out_dir == out_dir.parent:
        raise ValueError(f"refusing to use filesystem root as output directory: {out_dir}")
    if out_dir.is_symlink():
        raise ValueError(f"output directory must not be a symlink: {out_dir}")
    if src == out_dir or src.is_relative_to(out_dir) or out_dir.is_relative_to(src):
        raise ValueError("output directory must be distinct from source MenuBarAgent.app")
    _validate_existing_output_dir(out_dir)
    return out_dir


def build_bundle(source_app: Path, output_dir: Path) -> dict:
    """Patch, re-sign, and verify a local 26C62 MenuBarAgent.app into output_dir.

    Never mutates source_app. Refuses symlink targets and non-empty unmanaged
    directories, and restores any previous managed output if publish fails.
    Emits:
      - output_dir/MenuBarAgent.app
      - output_dir/MenuBarAgent.module
      - output_dir/dynamic-island.json
      - output_dir/SHA256SUMS
    """
    src = Path(source_app).expanduser().resolve()
    if not src.is_dir():
        raise FileNotFoundError(f"source app bundle not found: {src}")
    src_exe = src / EXECUTABLE_REL
    src_plist = src / INFO_PLIST_REL
    if not src_exe.is_file() or not src_plist.is_file():
        raise ValueError(f"incomplete MenuBarAgent.app bundle: {src}")

    out_dir = _resolve_safe_output_dir(src, output_dir)

    info = plistlib.loads(src_plist.read_bytes())
    if info.get("CFBundleIdentifier") != BUNDLE_ID:
        raise ValueError(
            f"unexpected CFBundleIdentifier {info.get('CFBundleIdentifier')!r} (expected {BUNDLE_ID!r})"
        )

    orig_entitlements = _extract_entitlements(src)
    orig_raw = src_exe.read_bytes()
    orig_sha256 = hashlib.sha256(orig_raw).hexdigest()
    arm64e_orig, container_kind = extract_arm64e_slice(orig_raw)
    arm64e_orig_sha256 = hashlib.sha256(arm64e_orig).hexdigest()
    patched_arm64e = patch_arm64e_binary(arm64e_orig)

    out_dir.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".di-stage-", dir=out_dir.parent) as tmp:
        stage = Path(tmp) / "out"
        stage.mkdir(mode=0o755)
        dst_app = stage / "MenuBarAgent.app"
        _copy_app_bundle(src, dst_app)
        dst_exe = dst_app / EXECUTABLE_REL
        dst_exe.write_bytes(patched_arm64e)
        _normalize_bundle_permissions(dst_app, dst_exe)

        sp.run(
            [
                "codesign",
                "--force",
                "--sign",
                "-",
                "--timestamp=none",
                "--preserve-metadata=identifier,entitlements",
                "--generate-entitlement-der",
                "--digest-algorithm=sha256",
                str(dst_app),
            ],
            check=True,
        )
        _normalize_bundle_permissions(dst_app, dst_exe)

        sp.run(["codesign", "--verify", "--strict", "--verbose=2", str(dst_app)], check=True)
        if shutil.which("xcrun"):
            sp.run(["xcrun", "dyld_info", "-validate_only", str(dst_exe)], check=True)

        cs_info = sp.check_output(
            ["codesign", "-dvvv", "--arch=arm64e", str(dst_app)],
            stderr=sp.STDOUT,
            text=True,
        )
        if f"Identifier={BUNDLE_ID}" not in cs_info.splitlines():
            raise ValueError("re-signed bundle lost com.apple.MenuBarAgent identifier")
        if "Format=app bundle with Mach-O thin (arm64e)" not in cs_info.splitlines():
            raise ValueError("re-signed bundle is not thin arm64e")
        if "Signature=adhoc" not in cs_info.splitlines():
            raise ValueError("expected ad-hoc signature")
        m_cd = re.search(r"^CDHash=([0-9a-f]{40})$", cs_info, re.MULTILINE)
        if not m_cd:
            raise ValueError("failed to extract arm64e CDHash from codesign output")
        codesign_cdhash = m_cd.group(1)

        signed_bytes = dst_exe.read_bytes()
        verify_patched_instructions(signed_bytes)
        cs_blob = parse_codesign_superblob(signed_bytes)
        if cs_blob["cdhash"] != codesign_cdhash:
            raise ValueError(
                f"CDHash mismatch between codesign ({codesign_cdhash}) and Mach-O ({cs_blob['cdhash']})"
            )
        if not (cs_blob["flags"] & CS_ADHOC):
            raise ValueError("CodeDirectory missing CS_ADHOC flag")
        if cs_blob["page_shift"] != ARM64E_PAGE_SHIFT:
            raise ValueError(f"unexpected code page shift {cs_blob['page_shift']} (expected {ARM64E_PAGE_SHIFT})")
        if not (cs_blob["has_entitlements"] and cs_blob["has_der_entitlements"]):
            raise ValueError("re-signed CodeSignature missing XML or DER entitlements")

        new_entitlements = _extract_entitlements(dst_app)
        if new_entitlements != orig_entitlements:
            raise ValueError("entitlements drifted during re-signing")
        if not (dst_app / CODE_RESOURCES_REL).is_file():
            raise ValueError("missing sealed Contents/_CodeSignature/CodeResources")

        module_bytes = build_trust_module([codesign_cdhash])
        mod_uuid, parsed_hashes = parse_trust_module(module_bytes)
        if parsed_hashes != [codesign_cdhash]:
            raise ValueError("TrustCache v2 module self-check failed")
        module_path = stage / MODULE_NAME
        module_path.write_bytes(module_bytes)

        manifest = {
            "bundle_id": BUNDLE_ID,
            "patch_version": PATCH_VERSION,
            "arch": "arm64e",
            "input_container": container_kind,
            "input_sha256": orig_sha256,
            "input_arm64e_sha256": arm64e_orig_sha256,
            "patched_executable_sha256": hashlib.sha256(signed_bytes).hexdigest(),
            "patched_executable_bytes": len(signed_bytes),
            "cdhash": codesign_cdhash,
            "cdhash_full": cs_blob["cdhash_full"],
            "page_size": cs_blob["page_size"],
            "entitlement_count": len(new_entitlements),
            "trust_module_uuid": str(uuid.UUID(bytes=mod_uuid)),
            "trust_module_bytes": len(module_bytes),
            "trust_module_sha256": hashlib.sha256(module_bytes).hexdigest(),
            "patch_sites": [
                {
                    "offset": f"0x{s.offset:x}",
                    "original": f"0x{s.original:08x}",
                    "patched": f"0x{s.patched:08x}",
                    "description": s.description,
                }
                for s in PATCH_SITES
            ],
            "target_data_path": TARGET_DATA_PATH,
        }
        manifest_path = stage / MANIFEST_NAME
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

        sums_lines = [
            f"{_file_sha256(module_path)}  {MODULE_NAME}",
            f"{_file_sha256(manifest_path)}  {MANIFEST_NAME}",
            f"{_file_sha256(dst_exe)}  MenuBarAgent.app/{EXECUTABLE_REL.as_posix()}",
        ]
        (stage / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n")

        _validate_existing_output_dir(out_dir)
        backup_container: Path | None = None
        backup: Path | None = None
        if out_dir.exists():
            backup_container = Path(
                tempfile.mkdtemp(prefix=f".{out_dir.name}.backup-", dir=out_dir.parent)
            )
            backup = backup_container / out_dir.name
            try:
                os.rename(out_dir, backup)
            except BaseException:
                try:
                    backup_container.rmdir()
                except OSError:
                    pass
                raise
        try:
            os.rename(stage, out_dir)
        except BaseException as publish_exc:
            if backup is not None and backup.exists():
                if out_dir.exists() or out_dir.is_symlink():
                    raise RuntimeError(
                        f"failed to publish {out_dir} and target path reappeared before rollback; "
                        f"previous output preserved at {backup}"
                    ) from publish_exc
                try:
                    os.rename(backup, out_dir)
                except OSError as restore_exc:
                    raise RuntimeError(
                        f"failed to publish {out_dir} and failed to restore previous output "
                        f"({restore_exc}); previous output preserved at {backup}"
                    ) from publish_exc
                if backup_container is not None:
                    try:
                        backup_container.rmdir()
                    except OSError:
                        pass
            raise
        if backup_container is not None:
            shutil.rmtree(backup_container)

    return manifest
