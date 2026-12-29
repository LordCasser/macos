# SPDX-License-Identifier: BSD-2-Clause-Patent
"""On-demand Dynamic Island builder and TrustCache v2 helpers for Gaokun3 (26C62).

Patches the five verified arm64e instructions in Apple's macOS 27.3 (26C62)
MenuBarAgent binary so the idle black sensor shield is omitted and the idle
pill geometry collapses to zero while keeping all active Dynamic Island
presentations intact. Never embeds or tracks any Apple binary or resource.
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
TARGET_DATA_PATH = "/private/var/gaokun3/dynamic-island/MenuBarAgent.app"
SYSTEM_APP_PATH = "/System/Library/CoreServices/MenuBarAgent.app"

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


@dataclass(frozen=True)
class PatchSite:
    offset: int
    original: int
    patched: int
    description: str


# Verified against live 26C62 MenuBarAgent arm64e slice (8,095,072 bytes):
# - 0x1B7BFC: inside OrderedDictionary builder (0x1001b7af4..0x1001b7ddc).
#   After initializing empty OrderedDictionary at [x22] and carving pure stack
#   allocas, jumps directly to epilogue 0x1001b7dc4 (sub sp, x29, #0x40; ...; retab)
#   with zero ARC or stack leaks.
# - 0x13A644..0x13A668: inside idle geometry builder around leaf struct init
#   0x10021dfbc (which only reads v0 and x8, never x20). Zeroes idle pill CGSize
#   and height/radius while re-anchoring the two subsequent x8 outputs directly
#   off x19 (0x4d0 + 0xa0 = 0x570, 0x4d0 + 0x140 = 0x610) before 0x13a69c
#   unconditionally reloads x20.
PATCH_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        offset=0x1B7BFC,
        original=0xB0002BA8,  # adrp x8, 1397
        patched=0x14000072,   # b +0x1c8 -> 0x1001b7dc4 (epilogue)
        description="omit idle black sensor shield entry from OrderedDictionary",
    ),
    PatchSite(
        offset=0x13A644,
        original=0x91134274,  # add x20, x19, #0x4d0
        patched=0x4F00E400,   # movi.2d v0, #0
        description="zero idle pill CGSize before leaf initializer",
    ),
    PatchSite(
        offset=0x13A650,
        original=0x91028288,  # add x8, x20, #0xa0
        patched=0x9115C268,   # add x8, x19, #0x570
        description="re-anchor second geometry output pointer off x19",
    ),
    PatchSite(
        offset=0x13A65C,
        original=0x91050288,  # add x8, x20, #0x140
        patched=0x91184268,   # add x8, x19, #0x610
        description="re-anchor third geometry output pointer off x19",
    ),
    PatchSite(
        offset=0x13A668,
        original=0xFD48CA60,  # ldr d0, [x19, #0x1190]
        patched=0x4F00E400,   # movi.2d v0, #0
        description="zero idle pill height/radius scalar",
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
    """Validate all 5 original 26C62 instructions and return patched arm64e bytes."""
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
    """Confirm all 5 patched instructions are present at their exact offsets."""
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


def build_bundle(source_app: Path, output_dir: Path) -> dict:
    """Patch, re-sign, and verify a local 26C62 MenuBarAgent.app into output_dir.

    Never mutates source_app. Emits:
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

    out_dir = Path(output_dir).expanduser().resolve()
    if src == out_dir or src.is_relative_to(out_dir) or out_dir.is_relative_to(src):
        raise ValueError("output directory must be distinct from source MenuBarAgent.app")
    out_dir.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".di-stage-", dir=out_dir.parent) as tmp:
        stage = Path(tmp) / "out"
        stage.mkdir(mode=0o755)
        dst_app = stage / "MenuBarAgent.app"
        shutil.copytree(src, dst_app, symlinks=True)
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

        if out_dir.exists():
            shutil.rmtree(out_dir)
        stage.rename(out_dir)

    return manifest
