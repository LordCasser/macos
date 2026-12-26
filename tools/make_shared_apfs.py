#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Rootless (zero-sudo) automated builder for .build/26C62/{Shared.raw,layout.json}.

Executes the full REPRODUCE.md Section 2 workflow automatically on macOS without sudo:
  1. Unpacks & AEA-decrypts Apple 26C62 IPSW payloads into .build/gaokun3/ipsw/26C62/
     (kernelcache.decompressed, 3 trustcaches, OS, SystemOS, AppOS).
  2. Creates a clean macOS 27.3 Data volume from /System/Library/Templates/Data with
     Setup Assistant skipped, an interactive admin account (UID 501, admin + staff,
     .skipbuddy), ANSI keyboard preset for Huawei 12d1:10b8 cover, and exact Apple
     UID/GID/mode/bsd_flags rewritten directly in the APFS fsroot B-tree + verified
     by /sbin/fsck_apfs -n.
  3. Clones OS into .build/26C62/Shared.raw, grows container to target size (default 36 GiB),
     merges Data (role D, grouped with System role S) via apfs-add-volumes.py, adds and
     inverts AppOS and SystemOS via diskutil + apfs_invert, normalizes APSB_ALLOC, and
     verifies the 4-volume container with /sbin/fsck_apfs -n, apfs_checkseal, and
     tools/_lib/shared_apfs.py inventory().
  4. Writes .build/26C62/layout.json with exact container/volume UUIDs, bytes, and store_guid.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import mmap
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
UF_COMPRESSED = 0x00000020
SF_RESTRICTED = 0x00080000

DEFAULT_GIB = 36
DEFAULT_DATA_UUID = "E7B1C4A2-8280-4A01-9D3E-6A0C00160001"
DEFAULT_STORE_GUID = "6A0C8280-2730-4C62-9A69-000026C62006"

TEMPLATE_REL = "System/Library/Templates/Data"
KEEP_PREFIXES = ("private/", "Users/", "Library/Preferences/", "Library/Keychains/")
READONLY_DIRS = (
    "Library/Apple",
    "Library/Application Support/Apple",
    "Library/Documentation",
    "Library/WebServer",
)
DSLOCAL_REL = "private/var/db/dslocal/nodes/Default"
SETUP_SKIP_REL = "Library/Managed Preferences/com.apple.SetupAssistant.managed.plist"
KEYBOARD_TYPE_REL = "Library/Preferences/com.apple.keyboardtype.plist"
USER_TEMPLATE_REL = "Library/User Template"
SETUP_SKIP_ITEMS = [
    "Accessibility", "AdditionalPrivacySettings", "Appearance", "AppleID", "AppStore",
    "Biometric", "Diagnostics", "DisplayTone", "EnableLockdownMode", "FileVault",
    "iCloudDiagnostics", "iCloudStorage", "Intelligence", "Location", "OSShowcase",
    "Privacy", "Restore", "Safety", "ScreenTime", "Siri", "SoftwareUpdate",
    "TermsOfAddress", "TextSize", "TOS", "TouchIDPrompt", "UnlockWithWatch",
    "Wallpaper", "Welcome",
]

TRUST_PINS = {
    "141-78788-086.dmg.aea": "bc0bd959479decc440e687e6cc00420e8fb9044f4fea0b8cff789295cd4c61b7",
    "141-78703-088.dmg.aea": "7420762e3b96a4b8704efcfa26abaee0c2ccd9b7db386514efedb5caabf29e80",
    "141-78526-089.dmg": "f05a6023367b26c6eb2258c41028faab48c4176909cf4b1da918b9a57d6d6284",
}


def log(msg: str) -> None:
    print(f"[make_shared_apfs] {msg}", flush=True)


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def parse_im4p_payload(data: bytes) -> bytes:
    def _der(buf: bytes, at: int) -> tuple[int, int, int]:
        tag, length = buf[at], buf[at + 1]
        at += 2
        if length & 0x80:
            cnt = length & 0x7F
            length = int.from_bytes(buf[at : at + cnt], "big")
            at += cnt
        return tag, at, length

    tag, start, length = _der(data, 0)
    if tag != 0x30:
        raise ValueError("invalid DER sequence in IM4P")
    at, items = start, []
    while at < start + length:
        _, body, sz = _der(data, at)
        items.append(data[body : body + sz])
        at = body + sz
    if len(items) < 4 or items[0] != b"IM4P":
        raise ValueError("not an IM4P container")
    return items[3]


def parse_aea_auth_data(header_bytes: bytes) -> dict[str, str]:
    if header_bytes[:4] != b"AEA1":
        raise ValueError("not an AEA1 archive")
    auth_len = int.from_bytes(header_bytes[8:12], "little")
    ad = header_bytes[12 : 12 + auth_len]
    pos = 0
    out: dict[str, str] = {}
    while pos + 4 <= len(ad):
        elen = int.from_bytes(ad[pos : pos + 4], "little")
        if elen <= 4 or pos + elen > len(ad):
            break
        k, v = ad[pos + 4 : pos + elen].split(b"\x00", 1)
        out[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
        pos += elen
    return out


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else (b"\x00" * 32), ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def unwrap_aea_main_key(aea_path: Path, fcs_key_cache: Path | None = None) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    with aea_path.open("rb") as f:
        hdr = f.read(16384)
    meta = parse_aea_auth_data(hdr)
    fcs_resp = json.loads(meta["com.apple.wkms.fcs-response"])
    key_url = meta["com.apple.wkms.fcs-key-url"]

    pem_bytes: bytes | None = None
    if fcs_key_cache and fcs_key_cache.is_file():
        pem_bytes = fcs_key_cache.read_bytes()
    if not pem_bytes:
        if not key_url.startswith("https://"):
            raise ValueError(f"refusing non-HTTPS FCS key URL: {key_url}")
        with urllib.request.urlopen(key_url, timeout=30) as resp:
            pem_bytes = resp.read()
        if fcs_key_cache:
            fcs_key_cache.parent.mkdir(parents=True, exist_ok=True)
            fcs_key_cache.write_bytes(pem_bytes)

    priv = serialization.load_pem_private_key(pem_bytes.strip(), password=None)
    assert isinstance(priv, ec.EllipticCurvePrivateKey)
    enc = base64.b64decode(fcs_resp["enc-request"])
    ct = base64.b64decode(fcs_resp["wrapped-key"])
    peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enc)
    dh = priv.exchange(ec.ECDH(), peer_pub)
    pk_rm = priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    kem_suite = b"KEM\x00\x10"
    hpke_suite = b"HPKE\x00\x10\x00\x01\x00\x02"

    def l_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)

    def l_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
        return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)

    eae_prk = l_extract(kem_suite, b"", b"eae_prk", dh)
    shared = l_expand(kem_suite, eae_prk, b"shared_secret", enc + pk_rm, 32)
    ctx = b"\x00" + l_extract(hpke_suite, b"", b"psk_id_hash", b"") + l_extract(hpke_suite, b"", b"info_hash", b"")
    secret = l_extract(hpke_suite, shared, b"secret", b"")
    key = l_expand(hpke_suite, secret, b"key", ctx, 32)
    nonce = l_expand(hpke_suite, secret, b"base_nonce", ctx, 12)
    return AESGCM(key).decrypt(nonce, ct, b"")


def unpack_ipsw_26c62(ipsw_path: Path, cache_dir: Path, fcs_key_cache: Path | None) -> dict[str, Path]:
    locks = tomllib.loads((ROOT / "pins/apple.lock.toml").read_text())
    expected_kc_sha = locks["kernelcache"]["uncompressed_sha256"]
    kc_member = locks["kernelcache"]["member"]
    cache_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(ipsw_path, "r") as zf:
        names = set(zf.namelist())

        def find_member(leaf: str) -> str:
            if leaf in names:
                return leaf
            matches = [n for n in names if Path(n).name == leaf]
            if len(matches) != 1:
                raise RuntimeError(f"member {leaf} not uniquely found in IPSW: {matches}")
            return matches[0]

        # 1. Decompress kernelcache.release.mac17j -> kernelcache.decompressed
        kc_out = cache_dir / "kernelcache.decompressed"
        if not kc_out.is_file() or sha256_file(kc_out) != expected_kc_sha:
            log(f"extracting & LZFSE-decoding {kc_member}...")
            im4p_raw = zf.read(find_member(kc_member))
            payload = parse_im4p_payload(im4p_raw)
            lzfse_tmp = cache_dir / "kernelcache.lzfse.tmp"
            fat_tmp = cache_dir / "kernelcache.fat.tmp"
            lzfse_tmp.write_bytes(payload)
            subprocess.run(
                ["/usr/bin/compression_tool", "-decode", "-a", "lzfse", "-i", str(lzfse_tmp), "-o", str(fat_tmp)],
                check=True,
            )
            fat = fat_tmp.read_bytes()
            lzfse_tmp.unlink(missing_ok=True)
            fat_tmp.unlink(missing_ok=True)
            if fat[:4] == b"\xca\xfe\xba\xbe":
                cnt = struct.unpack(">I", fat[4:8])[0]
                slices = [struct.unpack(">5I", fat[8 + 20 * i : 28 + 20 * i]) for i in range(cnt)]
                arm64 = [s for s in slices if s[0] == 0x0100000C]
                if len(arm64) != 1:
                    raise RuntimeError("expected single arm64 slice in kernelcache")
                _, _, off, sz, _ = arm64[0]
                fat = fat[off : off + sz]
            kc_out.write_bytes(fat)
            if sha256_file(kc_out) != expected_kc_sha:
                raise RuntimeError("kernelcache.decompressed SHA-256 mismatch")
        log(f"verified {kc_out.name} ({expected_kc_sha[:16]}...)")

        # 2. Extract 3 trustcaches + write .trustcache.json metadata for rebuild.configure()
        for base_name, expected_payload_sha in TRUST_PINS.items():
            tc_leaf = base_name + ".trustcache"
            tc_member = find_member(tc_leaf)
            tc_out = cache_dir / tc_leaf
            tc_json = cache_dir / (tc_leaf + ".json")
            if not tc_out.is_file():
                tc_out.write_bytes(zf.read(tc_member))
            payload_sha = hashlib.sha256(parse_im4p_payload(tc_out.read_bytes())).hexdigest()
            if payload_sha != expected_payload_sha:
                raise RuntimeError(f"trustcache payload SHA-256 mismatch for {tc_leaf}: {payload_sha}")
            tc_json.write_text(
                json.dumps(
                    {
                        "component": tc_leaf,
                        "member": tc_member,
                        "size": tc_out.stat().st_size,
                        "sha256": sha256_file(tc_out),
                        "source": "local",
                    },
                    indent=2,
                )
                + "\n"
            )

        # 3. Extract & decrypt OS, SystemOS, AppOS DMGs
        plain_paths: dict[str, Path] = {}
        for role, key in (("os", "os"), ("systemos", "systemos"), ("app", "appos")):
            vol_cfg = locks["volumes"][key]
            member_leaf = vol_cfg["member"]
            want_bytes = int(vol_cfg["plaintext_bytes"])
            member_path = find_member(member_leaf)
            plain_name = member_leaf.removesuffix(".aea")
            plain_out = cache_dir / plain_name
            plain_json = cache_dir / (plain_name + ".json")

            if plain_out.is_file() and plain_out.stat().st_size == want_bytes:
                log(f"reusing verified plaintext {plain_name} ({want_bytes >> 20} MiB)")
                plain_paths[role] = plain_out
                continue

            extracted = cache_dir / member_leaf
            info = zf.getinfo(member_path)
            if not extracted.is_file() or extracted.stat().st_size != info.file_size:
                log(f"extracting {member_leaf} ({info.file_size >> 20} MiB)...")
                part = extracted.with_suffix(extracted.suffix + ".partial")
                h = hashlib.sha256()
                with zf.open(member_path) as src, part.open("wb") as dst:
                    while chunk := src.read(8 << 20):
                        dst.write(chunk)
                        h.update(chunk)
                part.replace(extracted)
                (cache_dir / (member_leaf + ".json")).write_text(
                    json.dumps(
                        {
                            "component": role,
                            "member": member_path,
                            "size": extracted.stat().st_size,
                            "sha256": h.hexdigest(),
                            "source": "local",
                        },
                        indent=2,
                    )
                    + "\n"
                )

            if member_leaf.endswith(".aea"):
                aea_sha = sha256_file(extracted)
                main_key = unwrap_aea_main_key(extracted, fcs_key_cache)
                key_b64 = "base64:" + base64.b64encode(main_key).decode("ascii")
                log(f"decrypting {member_leaf} via /usr/bin/aea...")
                part_plain = plain_out.with_suffix(".dmg.partial")
                part_plain.unlink(missing_ok=True)
                subprocess.run(
                    [
                        "/usr/bin/aea",
                        "decrypt",
                        "-i",
                        str(extracted),
                        "-o",
                        str(part_plain),
                        "-key-value",
                        key_b64,
                    ],
                    check=True,
                )
                if part_plain.stat().st_size != want_bytes:
                    raise RuntimeError(f"decrypted {plain_name} size {part_plain.stat().st_size} != {want_bytes}")
                part_plain.replace(plain_out)
                plain_sha = sha256_file(plain_out)
                plain_json.write_text(
                    json.dumps(
                        {
                            "member": member_path,
                            "aea_sha256": aea_sha,
                            "size": want_bytes,
                            "sha256": plain_sha,
                        },
                        indent=2,
                    )
                    + "\n"
                )
                # Remove multi-GB .aea archive once plaintext DMG + JSON receipts are verified.
                extracted.unlink(missing_ok=True)
            else:
                if plain_out.stat().st_size != want_bytes:
                    raise RuntimeError(f"{plain_name} size {plain_out.stat().st_size} != {want_bytes}")

            plain_paths[role] = plain_out

    return plain_paths


def load_apfstools():
    apfs_py = ROOT / ".build/upstream/onepluspad-2pro-macos/image/apfs-tools/scripts/apfs-add-volumes.py"
    sys.path[:0] = [
        str(apfs_py.parents[2]),
        str(ROOT / ".build/src/UniXNU/drivers/DarwinBoot/Test"),
    ]
    spec = importlib.util.spec_from_file_location("apfstools", apfs_py)
    lib = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(lib)
    return lib


def prepare_readable_os_clone(os_dmg: Path, clone_dmg: Path, lib) -> dict[str, tuple[int, int, int, int]]:
    """Create an instant APFS CoW clone of os_dmg, capture exact Apple (uid, gid, imode, flags)
    for every inode under /System/Library/Templates/Data from the raw fsroot B-tree, and relax
    permissions in the throwaway clone so non-root VFS mounts can read 0700/0440 entries and
    transparently decompress UF_COMPRESSED (decmpfs) files without sudo."""
    if subprocess.run(["/bin/cp", "-c", str(os_dmg), str(clone_dmg)]).returncode != 0:
        shutil.copyfile(os_dmg, clone_dmg)

    img = lib.Image(clone_dmg)
    bs = lib.Blocks(img)
    txn = lib.Transaction(bs)
    (_, _, _, apsb), = txn.volumes()
    om_blk = lib.u64(apsb, lib.APSB_OMAP)
    om = lib.object_block(bs.read([om_blk])[om_blk], om_blk, lib.OBJECT_TYPE_OMAP)
    omap: dict[int, int] = {}
    for n in lib.read_tree(bs, lib.u64(om, 48)):
        if not n.level:
            for ko, _, vo, _ in n.records:
                omap[lib.u64(n.data, ko)] = lib.u64(n.data, vo + 8)

    fs_nodes = lib.read_tree(bs, lib.u64(apsb, lib.APSB_ROOT_TREE), omap)
    inodes: dict[int, tuple[object, int]] = {}
    children: dict[int, list[tuple[str, int]]] = {}
    for n in fs_nodes:
        if n.level:
            continue
        for ko, _, vo, _ in n.records:
            k = lib.u64(n.data, ko)
            rt = k >> lib.TYPE_SHIFT
            oid = k & lib.OBJ_ID_MASK
            if rt == 3:
                inodes[oid] = (n, vo)
            elif rt == 9:
                nlen = struct.unpack_from("<I", n.data, ko + 8)[0] & 0x3FF
                name = bytes(n.data[ko + 12 : ko + 12 + nlen]).rstrip(b"\0").decode("utf-8", "surrogateescape")
                cino = struct.unpack_from("<Q", n.data, vo)[0]
                children.setdefault(oid, []).append((name, cino))

    my_uid, my_gid = os.getuid(), os.getgid()
    dirty = set()
    cur = 2
    for part in TEMPLATE_REL.split("/"):
        n, vo = inodes[cur]
        cm = struct.unpack_from("<H", n.data, vo + 80)[0]
        struct.pack_into("<IIH", n.data, vo + 72, my_uid, my_gid, (cm & 0o170000) | 0o755)
        dirty.add(n)
        cur = dict(children[cur])[part]

    orig_meta: dict[str, tuple[int, int, int, int]] = {}
    stack = [("", cur)]
    while stack:
        rel, ino = stack.pop()
        n, vo = inodes[ino]
        bflags, uid, gid, cm = struct.unpack_from("<IIIH", n.data, vo + 68)
        orig_meta[rel] = (uid, gid, stat.S_IMODE(cm), bflags & ~(SF_RESTRICTED | UF_COMPRESSED))
        struct.pack_into("<IIH", n.data, vo + 72, my_uid, my_gid, (cm & 0o170000) | 0o755)
        dirty.add(n)
        if stat.S_ISDIR(cm):
            for cname, cino in children.get(ino, ()):
                stack.append((f"{rel}/{cname}" if rel else cname, cino))

    for n in dirty:
        img.put(omap[n.name], n.data)
    img.map.flush()
    img.map.close()
    img.handle.close()
    return orig_meta


def remove_volume_logs(mount: Path) -> None:
    """Remove host fseventsd / Spotlight state before detaching a staging Data volume."""
    for name in (".fseventsd", ".Spotlight-V100"):
        path = mount / name
        if name == ".fseventsd" and path.is_dir():
            (path / "no_log").touch()
        for _ in range(10):
            if subprocess.run(["rm", "-rf", str(path)]).returncode == 0 and not path.exists():
                break
            subprocess.run(["sleep", "1"])


def build_rootless_data_cdr(
    os_dmg: Path,
    out_cdr: Path,
    lib,
    *,
    data_uuid: str,
    username: str,
    password: str,
    real_name: str,
) -> None:
    """Create a 768 MiB APFS Data volume without sudo, fixing exact UID/GID/mode/bsd_flags in APFS fsroot."""
    out_cdr.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="gk3-data-", dir=out_cdr.parent) as td_str:
        td = Path(td_str)
        clone_dmg = td / "os_readable.dmg"
        orig_meta = prepare_readable_os_clone(os_dmg, clone_dmg, lib)
        os_mnt = td / "os"
        os_mnt.mkdir()
        att_os = plistlib.loads(
            subprocess.check_output(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify", "-mountpoint", str(os_mnt), "-plist", str(clone_dmg)]
            )
        )
        os_dev = att_os["system-entities"][0]["dev-entry"]
        desired_meta: dict[str, tuple[int, int, int, int]] = {"": orig_meta[""]}
        try:
            template = os_mnt / TEMPLATE_REL
            if not (os_mnt / "sbin/launchd").is_file() or not template.is_dir():
                raise RuntimeError(f"invalid macOS OS image: {os_dmg}")

            scratch_cdr = td / "data_seed.cdr"
            subprocess.run(
                [
                    "hdiutil", "create", "-size", "768m", "-layout", "NONE",
                    "-fs", "APFS", "-volname", "Data", "-type", "UDTO", str(scratch_cdr),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            if (td / "data_seed.cdr.cdr").is_file():
                (td / "data_seed.cdr.cdr").rename(scratch_cdr)

            data_mnt = td / "data_mnt"
            data_mnt.mkdir()
            att_data = plistlib.loads(
                subprocess.check_output(
                    ["hdiutil", "attach", "-nobrowse", "-mountpoint", str(data_mnt), "-plist", str(scratch_cdr)]
                )
            )
            data_dev = att_data["system-entities"][0]["dev-entry"]
            try:
                # Walk template directly: symlink READONLY_DIRS and non-KEEP files, copy kept files & dirs,
                # while applying exact Apple (uid, gid, mode, flags) captured from raw fsroot!
                for cur, dirs, files in os.walk(template, followlinks=False):
                    cur_path = Path(cur)
                    rel_dir = cur_path.relative_to(template).as_posix()
                    rel_dir = "" if rel_dir == "." else rel_dir

                    kept_subdirs: list[str] = []
                    for d in list(dirs):
                        src_d = cur_path / d
                        rel_d = f"{rel_dir}/{d}" if rel_dir else d
                        st = os.lstat(src_d)
                        o_uid, o_gid, o_mode, o_flags = orig_meta.get(
                            rel_d, (0, 0, stat.S_IMODE(st.st_mode), 0)
                        )
                        dst_d = data_mnt / rel_d
                        if rel_d in READONLY_DIRS:
                            os.symlink(f"/{TEMPLATE_REL}/{rel_d}", dst_d)
                            desired_meta[rel_d] = (o_uid, o_gid, 0o755, 0)
                        elif stat.S_ISLNK(st.st_mode):
                            os.symlink(os.readlink(src_d), dst_d)
                            desired_meta[rel_d] = (o_uid, o_gid, o_mode, 0)
                        else:
                            dst_d.mkdir(exist_ok=True)
                            desired_meta[rel_d] = (o_uid, o_gid, o_mode, o_flags)
                            kept_subdirs.append(d)
                    dirs[:] = kept_subdirs

                    for fname in files:
                        src_f = cur_path / fname
                        rel_f = f"{rel_dir}/{fname}" if rel_dir else fname
                        st = os.lstat(src_f)
                        o_uid, o_gid, o_mode, o_flags = orig_meta.get(
                            rel_f, (0, 0, stat.S_IMODE(st.st_mode), 0)
                        )
                        dst_f = data_mnt / rel_f
                        if stat.S_ISLNK(st.st_mode):
                            os.symlink(os.readlink(src_f), dst_f)
                            desired_meta[rel_f] = (o_uid, o_gid, o_mode, 0)
                        elif stat.S_ISREG(st.st_mode):
                            if rel_f.startswith(KEEP_PREFIXES):
                                shutil.copyfile(src_f, dst_f)
                                desired_meta[rel_f] = (o_uid, o_gid, o_mode, o_flags)
                            else:
                                os.symlink(f"/{TEMPLATE_REL}/{rel_f}", dst_f)
                                desired_meta[rel_f] = (o_uid, o_gid, 0o755, 0)

                def ensure_root_dir(rel_p: str, mode: int = 0o755) -> Path:
                    parts = rel_p.split("/")
                    acc = ""
                    for part in parts:
                        acc = f"{acc}/{part}" if acc else part
                        p = data_mnt / acc
                        if not p.exists() and not p.is_symlink():
                            p.mkdir()
                        desired_meta.setdefault(acc, orig_meta.get(acc, (0, 0, mode, 0)))
                    return data_mnt / rel_p

                def write_owned_file(rel_p: str, content: bytes, uid: int, gid: int, mode: int) -> None:
                    parent_rel = "/".join(rel_p.split("/")[:-1])
                    if parent_rel:
                        ensure_root_dir(parent_rel, 0o755)
                    target = data_mnt / rel_p
                    if target.is_symlink() or target.exists():
                        target.unlink()
                    target.write_bytes(content)
                    desired_meta[rel_p] = (uid, gid, mode, 0)

                # Mark Setup Assistant done + managed SkipSetupItems
                write_owned_file("private/var/db/.AppleSetupDone", b"", 0, 0, 0o644)
                write_owned_file(
                    SETUP_SKIP_REL,
                    plistlib.dumps({"SkipSetupItems": SETUP_SKIP_ITEMS}, fmt=plistlib.FMT_XML),
                    0,
                    0,
                    0o644,
                )
                # Pre-register Huawei 12d1:10b8 cover (PID=4280, VID=4817) as ANSI (40)
                write_owned_file(
                    KEYBOARD_TYPE_REL,
                    plistlib.dumps({"keyboardtype": {"4280-4817-0": 40}}, fmt=plistlib.FMT_XML),
                    0,
                    0,
                    0o644,
                )
                # Ensure /private/etc/sudoers is strictly 0:0 0440
                if (data_mnt / "private/etc/sudoers").is_file():
                    desired_meta["private/etc/sudoers"] = (0, 0, 0o440, 0)

                # Create local administrator account (UID 501, GID 20, admin + staff)
                salt, iterations = os.urandom(32), 50000
                entropy = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, iterations, 128)
                shadow = plistlib.dumps(
                    {"SALTED-SHA512-PBKDF2": {"entropy": entropy, "iterations": iterations, "salt": salt}},
                    fmt=plistlib.FMT_BINARY,
                )
                user_guid = str(uuid.uuid4()).upper()
                user_plist = plistlib.dumps(
                    {
                        "name": [username],
                        "realname": [real_name],
                        "uid": ["501"],
                        "gid": ["20"],
                        "home": [f"/Users/{username}"],
                        "shell": ["/bin/zsh"],
                        "generateduid": [user_guid],
                        "passwd": ["********"],
                        "authentication_authority": [";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"],
                        "ShadowHashData": [shadow],
                        "_writers_passwd": [username],
                        "_writers_realname": [username],
                        "_writers_hint": [username],
                    },
                    fmt=plistlib.FMT_BINARY,
                )
                write_owned_file(f"{DSLOCAL_REL}/users/{username}.plist", user_plist, 0, 0, 0o600)
                for grp in ("admin", "staff"):
                    grp_rel = f"{DSLOCAL_REL}/groups/{grp}.plist"
                    grp_path = data_mnt / grp_rel
                    rec = plistlib.loads(grp_path.read_bytes())
                    rec["users"] = [u for u in rec.get("users", []) if u != username] + [username]
                    rec["groupmembers"] = [g for g in rec.get("groupmembers", []) if g != user_guid] + [user_guid]
                    write_owned_file(grp_rel, plistlib.dumps(rec, fmt=plistlib.FMT_BINARY), 0, 0, 0o600)

                # Create user home from User Template + .skipbuddy (prevents MiniBuddy black screen)
                home_rel = f"Users/{username}"
                home_dir = data_mnt / home_rel
                home_dir.mkdir(parents=True, exist_ok=True)
                for part in ("Non_localized", "English.lproj"):
                    ut_src = template / USER_TEMPLATE_REL / part
                    if ut_src.is_dir():
                        subprocess.run(["ditto", str(ut_src), str(home_dir)], check=True)
                (home_dir / ".skipbuddy").touch()

                def user_tpl_meta(sub_rel: str, fallback_mode: int) -> tuple[int, int]:
                    if not sub_rel:
                        return (0o750, 0)
                    for part in ("English.lproj", "Non_localized"):
                        key = f"{USER_TEMPLATE_REL}/{part}/{sub_rel}"
                        if key in orig_meta:
                            return (orig_meta[key][2], orig_meta[key][3])
                    return (fallback_mode, 0)

                for cur_h, h_dirs, h_files in os.walk(home_dir, followlinks=False):
                    cp = Path(cur_h)
                    rp = cp.relative_to(data_mnt).as_posix()
                    sub_rp = "" if rp == home_rel else rp.removeprefix(home_rel + "/")
                    st_h = os.lstat(cp)
                    hm, hflg = user_tpl_meta(sub_rp, stat.S_IMODE(st_h.st_mode))
                    desired_meta[rp] = (501, 20, hm, hflg)
                    for hf in h_files:
                        fp = cp / hf
                        frp = fp.relative_to(data_mnt).as_posix()
                        sub_frp = frp.removeprefix(home_rel + "/")
                        st_f = os.lstat(fp)
                        fm, fflg = user_tpl_meta(sub_frp, 0o644 if hf == ".skipbuddy" else stat.S_IMODE(st_f.st_mode))
                        desired_meta[frp] = (501, 20, fm, fflg)
                    for hd in h_dirs:
                        dp = cp / hd
                        if dp.is_symlink():
                            drp = dp.relative_to(data_mnt).as_posix()
                            sub_drp = drp.removeprefix(home_rel + "/")
                            dm, dflg = user_tpl_meta(sub_drp, 0o755)
                            desired_meta[drp] = (501, 20, dm, dflg)

                desired_meta[home_rel] = (501, 20, 0o750, 0)
                for priv_sub in ("Desktop", "Documents", "Downloads", "Library", "Movies", "Music", "Pictures"):
                    sub_rel = f"{home_rel}/{priv_sub}"
                    if (data_mnt / sub_rel).is_dir():
                        _, cur_flg = desired_meta.get(sub_rel, (501, 20, 0o700, 0))[2:]
                        desired_meta[sub_rel] = (501, 20, 0o700, cur_flg)
                perms_plist = template / USER_TEMPLATE_REL / "__permissions.plist"
                if perms_plist.is_file():
                    for entry in plistlib.loads(perms_plist.read_bytes()):
                        if entry.get("Command") == "CHMOD":
                            mval = int(entry["Argument"], 8)
                            for p_item in entry.get("Paths", []):
                                rel_item = f"{home_rel}/{p_item.lstrip('/')}"
                                if rel_item in desired_meta:
                                    u_id, g_id, _, flg = desired_meta[rel_item]
                                    desired_meta[rel_item] = (u_id, g_id, mval, flg)
                remove_volume_logs(data_mnt)
            finally:
                subprocess.run(["hdiutil", "detach", data_dev], check=True, stdout=subprocess.DEVNULL)
        finally:
            subprocess.run(["hdiutil", "detach", os_dev], check=True, stdout=subprocess.DEVNULL)
            clone_dmg.unlink(missing_ok=True)

        # Rewrite APFS Volume UUID + exact UID/GID/mode/bsd_flags directly in APFS B-tree leaves
        img = lib.Image(scratch_cdr)
        bs = lib.Blocks(img)
        txn = lib.Transaction(bs)
        (idx, oid, blk, apsb), = txn.volumes()
        apsb[240:256] = uuid.UUID(data_uuid).bytes
        img.put(blk, apsb)

        vol = lib.Volume(bs, blk, apsb, files=True)
        inodes: dict[int, tuple[object, int]] = {}
        parent_map: dict[int, list[tuple[str, int]]] = {}
        for node in vol.fs_nodes:
            if node.level:
                continue
            for ko, _, vo, _ in node.records:
                k = lib.u64(node.data, ko)
                rtype = k >> lib.TYPE_SHIFT
                obj_id = k & lib.OBJ_ID_MASK
                if rtype == 3:  # APFS_TYPE_INODE
                    inodes[obj_id] = (node, vo)
                elif rtype == 9:  # APFS_TYPE_DIR_REC
                    nlen = struct.unpack_from("<I", node.data, ko + 8)[0] & 0x3FF
                    name = bytes(node.data[ko + 12 : ko + 12 + nlen]).rstrip(b"\0").decode("utf-8", "surrogateescape")
                    child_ino = struct.unpack_from("<Q", node.data, vo)[0]
                    parent_map.setdefault(obj_id, []).append((name, child_ino))

        # BFS from APFS root directory inode (2) to map relative POSIX path -> inode number
        path_to_ino: dict[str, int] = {"": 2}
        queue = [("", 2)]
        while queue:
            cur_rel, cur_ino = queue.pop()
            for cname, cino in parent_map.get(cur_ino, ()):
                crel = f"{cur_rel}/{cname}" if cur_rel else cname
                path_to_ino[crel] = cino
                if cino in parent_map:
                    queue.append((crel, cino))

        dirty_nodes = set()
        rewritten = 0
        for rel_path, (want_uid, want_gid, want_imode, want_flags) in desired_meta.items():
            ino = path_to_ino.get(rel_path)
            if ino is None or ino not in inodes:
                continue
            node, vo = inodes[ino]
            cur_mode = struct.unpack_from("<H", node.data, vo + 80)[0]
            new_mode = (cur_mode & 0o170000) | (want_imode & 0o7777)
            struct.pack_into("<IIIH", node.data, vo + 68, want_flags, want_uid, want_gid, new_mode)
            dirty_nodes.add(node)
            rewritten += 1

        for node in dirty_nodes:
            paddr = vol.objects[node.name][1]
            img.put(paddr, node.data)

        img.map.flush()
        img.map.close()
        img.handle.close()
        log(f"rewrote {rewritten} APFS Data inodes across {len(dirty_nodes)} B-tree leaf blocks; running fsck_apfs...")
        subprocess.run(["/sbin/fsck_apfs", "-n", str(scratch_cdr)], check=True)
        scratch_cdr.replace(out_cdr)


def compute_volume_blocks(lib, bs, block: int, sb: bytearray, sealed: bool) -> int:
    u = lib.u64
    om = u(sb, lib.APSB_OMAP)
    omap = lib.object_block(bs.read([om])[om], om, lib.OBJECT_TYPE_OMAP)
    nodes = lib.read_tree(bs, u(omap, 48))
    meta = [block, om]
    for n in nodes:
        if n.level:
            continue
        for _, _, val, _ in n.records:
            flags, size, addr = struct.unpack_from("<IIQ", n.data, val)
            if size != PAGE or not (flags == 0 or (sealed and flags == 8)):
                raise RuntimeError(f"unexpected APFS omap entry flags={flags} size={size}")
            meta.append(addr)
    ext = lib.read_tree(bs, u(sb, lib.APSB_EXTENTREF))
    nodes += ext + lib.read_tree(bs, u(sb, lib.APSB_SNAP_META))
    if sealed:
        nodes += lib.read_tree(bs, u(sb, 1032))
    total = len(meta) + len(nodes)
    for n in ext:
        if n.level:
            continue
        for key, _, val, _ in n.records:
            k = u(n.data, key)
            if (k >> lib.TYPE_SHIFT) != lib.APFS_TYPE_EXTENT:
                raise RuntimeError("non-extent record in extentref tree")
            total += u(n.data, val) & lib.OBJ_ID_MASK
    return total


def build_shared_raw(
    plain_paths: dict[str, Path],
    data_cdr: Path,
    shared_out: Path,
    layout_out: Path,
    lib,
    *,
    size_bytes: int,
    data_uuid: str,
    store_guid: str,
) -> dict:
    shared_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_shared = shared_out.with_suffix(".raw.partial")
    tmp_shared.unlink(missing_ok=True)

    # 1. APFS-clone OS DMG -> Shared.raw.partial and sparse-extend to size_bytes
    log(f"cloning OS DMG -> {tmp_shared.name} and sparse-extending to {size_bytes >> 30} GiB...")
    if subprocess.run(["/bin/cp", "-c", str(plain_paths["os"]), str(tmp_shared)]).returncode != 0:
        shutil.copyfile(plain_paths["os"], tmp_shared)
    with tmp_shared.open("r+b") as f:
        f.truncate(size_bytes)

    # 2. Grow APFS container to size_bytes and merge Data volume (slot 1, role D, grouped with System slot 0)
    log("growing APFS container and merging Data volume into System+Data volume group...")
    img = lib.Image(tmp_shared)
    lib.grow.grow_container(img, size_bytes // PAGE)

    data_img = lib.Image(data_cdr)
    data_bs = lib.Blocks(data_img)
    (_, _, d_blk, d_apsb), = lib.Transaction(data_bs).volumes()
    data_vol = lib.Volume(data_bs, d_blk, d_apsb, files=True)

    txn = lib.Transaction(lib.Blocks(img), xid_floor=data_vol.max_xid())
    group_uuid = uuid.UUID(data_uuid)
    (_, sys_oid, sys_blk, sys_apsb), = [v for v in txn.volumes() if v[0] == 0]
    lib.set_group(sys_apsb, group_uuid)
    struct.pack_into("<Q", sys_apsb, 16, txn.xid)
    new_sys_blk, = txn.place([(0, 1)])
    txn.put(new_sys_blk, sys_apsb)
    txn.map_object(sys_oid, new_sys_blk)
    txn.free([(sys_blk, 1)])

    struct.pack_into("<H", data_vol.apsb, lib.APSB_ROLE, lib.ROLES["D"])
    lib.set_group(data_vol.apsb, group_uuid)
    new_data_oid = txn.next_oid()
    next_oid = lib.move_volume(data_vol, txn, 1, new_data_oid, lib.u64(txn.sb, lib.NX_NEXT_OID))
    struct.pack_into("<Q", txn.sb, lib.NX_NEXT_OID, next_oid)
    txn.apply(img)

    data_img.map.close()
    data_img.handle.close()
    img.map.flush()
    img.map.close()
    img.handle.close()
    data_cdr.unlink(missing_ok=True)

    # 3. Attach Shared.raw, create & apfs_invert AppOS (slot 2) and SystemOS (slot 3)
    log("attaching container to invert AppOS and SystemOS sealed cryptexes...")
    att = plistlib.loads(
        subprocess.check_output(
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", "-plist", str(tmp_shared)]
        )
    )
    phys_dev = att["system-entities"][0]["dev-entry"]
    try:
        cont_dev = [
            e["dev-entry"]
            for e in att["system-entities"]
            if e.get("content-hint") == "EF57347C-0000-11AA-AA11-00306543ECAC"
        ][0]
        cont_ref = cont_dev.removeprefix("/dev/")
        for stage_name, src_dmg in (("GK3StageApp", plain_paths["app"]), ("GK3StageSysOS", plain_paths["systemos"])):
            log(f"staging & inverting {src_dmg.name} into {stage_name}...")
            subprocess.run(["diskutil", "apfs", "addVolume", cont_ref, "APFS", stage_name], check=True)
            apfs_list = plistlib.loads(subprocess.check_output(["diskutil", "apfs", "list", "-plist", cont_ref]))
            vol_dev = [v["DeviceIdentifier"] for v in apfs_list["Containers"][0]["Volumes"] if v["Name"] == stage_name][0]
            mp_info = plistlib.loads(subprocess.check_output(["diskutil", "info", "-plist", vol_dev]))
            mp = Path(mp_info["MountPoint"])
            inner_leaf = src_dmg.name
            shutil.copyfile(src_dmg, mp / inner_leaf)
            slice_num = vol_dev.rsplit("s", 1)[1]
            subprocess.run(["diskutil", "unmount", vol_dev], check=True)
            subprocess.run(
                [
                    "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_invert",
                    "-d",
                    cont_dev,
                    "-s",
                    slice_num,
                    "-n",
                    inner_leaf,
                ],
                check=True,
            )
    finally:
        subprocess.run(["hdiutil", "detach", phys_dev], check=True, stdout=subprocess.DEVNULL)

    # 4. Normalize APSB_ALLOC / reserve / quota and collect canonical UUIDs
    img = lib.Image(tmp_shared)
    bs = lib.Blocks(img)
    txn = lib.Transaction(bs)
    cont_uuid = str(uuid.UUID(bytes=bytes(txn.sb[72:88]))).upper()
    vols = txn.volumes()
    if len(vols) != 4:
        raise RuntimeError(f"expected 4 APFS volumes in Shared.raw, found {len(vols)}")
    vol_uuids: dict[str, str] = {}
    for (v_idx, _, v_blk, v_sb), role_key in zip(vols, ("os", "data", "app", "systemos"), strict=True):
        vol_uuids[role_key] = str(uuid.UUID(bytes=bytes(v_sb[240:256]))).upper()
        changed = False
        if lib.u64(v_sb, 72) or lib.u64(v_sb, 80):
            struct.pack_into("<QQ", v_sb, 72, 0, 0)
            changed = True
        actual_blocks = compute_volume_blocks(lib, bs, v_blk, v_sb, sealed=(v_idx >= 2))
        if lib.u64(v_sb, lib.APSB_ALLOC) != actual_blocks - 1:
            log(f"normalizing {role_key} fs_alloc_count: {lib.u64(v_sb, lib.APSB_ALLOC)} -> {actual_blocks - 1}")
            struct.pack_into("<Q", v_sb, lib.APSB_ALLOC, actual_blocks - 1)
            changed = True
        if changed:
            img.put(v_blk, v_sb)
    img.map.flush()
    img.map.close()
    img.handle.close()

    # 5. Verify with Apple fsck_apfs -n and apfs_checkseal
    log("running /sbin/fsck_apfs -n on 4-volume Shared.raw...")
    subprocess.run(["/sbin/fsck_apfs", "-n", str(tmp_shared)], check=True)

    log("verifying sealed AppOS and SystemOS slices with apfs_checkseal...")
    att_ro = plistlib.loads(
        subprocess.check_output(
            [
                "hdiutil", "attach", "-readonly", "-imagekey", "diskimage-class=CRawDiskImage",
                "-nomount", "-plist", str(tmp_shared),
            ]
        )
    )
    ro_phys = att_ro["system-entities"][0]["dev-entry"]
    try:
        ro_cont = [
            e["dev-entry"].removeprefix("/dev/")
            for e in att_ro["system-entities"]
            if e.get("content-hint") == "EF57347C-0000-11AA-AA11-00306543ECAC"
        ][0]
        apfs_ro = plistlib.loads(subprocess.check_output(["diskutil", "apfs", "list", "-plist", ro_cont]))
        sealed_targets = {vol_uuids["app"], vol_uuids["systemos"]}
        checked_seals = 0
        for v in apfs_ro["Containers"][0]["Volumes"]:
            v_uid = str(v.get("APFSVolumeUUID", "")).upper()
            if v_uid in sealed_targets:
                v_dev = "/dev/" + v["DeviceIdentifier"]
                subprocess.run(
                    ["/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_checkseal", "-P", v_dev],
                    check=True,
                )
                checked_seals += 1
        if checked_seals != 2:
            raise RuntimeError(f"expected 2 sealed volumes verified, got {checked_seals}")
    finally:
        subprocess.run(["hdiutil", "detach", ro_phys], check=True, stdout=subprocess.DEVNULL)

    layout = {
        "os": vol_uuids["os"],
        "data": vol_uuids["data"],
        "app": vol_uuids["app"],
        "systemos": vol_uuids["systemos"],
        "container": cont_uuid,
        "bytes": size_bytes,
        "store_guid": str(uuid.UUID(store_guid)).upper(),
    }
    tmp_shared.replace(shared_out)
    layout_out.write_text(json.dumps(layout, indent=2) + "\n")

    # 6. Cross-check with tools/_lib/shared_apfs.py inventory()
    sys.path.insert(0, str(ROOT / "tools/_lib"))
    os.environ["GK3_APFS_LAYOUT"] = str(layout_out)
    import shared_apfs  # noqa: E402

    with shared_out.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        ro_img = lib.Image.__new__(lib.Image)
        ro_img.map = blob
        areas = shared_apfs.inventory(ro_img, lib, layout)
    log(
        "ALL VERIFICATIONS PASSED! extents: "
        + ", ".join(f"{k}={sum(n for _, n in v)} blocks" for k, v in areas.items())
    )
    return layout


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--ipsw",
        type=Path,
        default=Path(os.environ.get("UNIXNU_IPSW", str(ROOT / ".build/ipsw/UniversalMac_27.3_26C62_Restore.ipsw"))),
    )
    ap.add_argument("--gib", type=int, default=DEFAULT_GIB, help="Shared.raw size in GiB (default: 36)")
    ap.add_argument("--user", default="gaokun", help="initial admin short username (default: gaokun)")
    ap.add_argument("--password", default="gaokun", help="initial admin password (default: gaokun)")
    ap.add_argument("--real-name", default="Gaokun3", help="display name for admin user")
    ap.add_argument("--data-uuid", default=DEFAULT_DATA_UUID)
    ap.add_argument("--store-guid", default=DEFAULT_STORE_GUID)
    ap.add_argument(
        "--fcs-key-cache",
        type=Path,
        default=ROOT / ".build/ipsw/fcs-key-26C62.pem",
        help="path to cached Apple FCS decryption key (fetched automatically if absent)",
    )
    args = ap.parse_args()

    ipsw_path = args.ipsw.expanduser().resolve()
    if not ipsw_path.is_file():
        raise SystemExit(f"[make_shared_apfs] missing IPSW: {ipsw_path}")
    size_bytes = args.gib * (1 << 30)
    if args.gib < 22 or (size_bytes % PAGE) != 0:
        raise SystemExit("[make_shared_apfs] --gib must be >= 22")

    ipsw_cache = ROOT / ".build/gaokun3/ipsw/26C62"
    plain_paths = unpack_ipsw_26c62(ipsw_path, ipsw_cache, args.fcs_key_cache.expanduser())
    lib = load_apfstools()

    out_dir = ROOT / ".build/26C62"
    out_dir.mkdir(parents=True, exist_ok=True)
    data_cdr = out_dir / "Data.seed.cdr"
    build_rootless_data_cdr(
        plain_paths["os"],
        data_cdr,
        lib,
        data_uuid=str(uuid.UUID(args.data_uuid)).upper(),
        username=args.user,
        password=args.password,
        real_name=args.real_name,
    )
    layout = build_shared_raw(
        plain_paths,
        data_cdr,
        out_dir / "Shared.raw",
        out_dir / "layout.json",
        lib,
        size_bytes=size_bytes,
        data_uuid=str(uuid.UUID(args.data_uuid)).upper(),
        store_guid=str(uuid.UUID(args.store_guid)).upper(),
    )
    print(json.dumps(layout, indent=2))


if __name__ == "__main__":
    main()
