#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a local patched + ad-hoc re-signed 26C62 MenuBarAgent.app and TrustCache v2 module.

Usage:
    python3 tools/build_dynamic_island.py --app /path/to/26C62/MenuBarAgent.app
    python3 tools/build_dynamic_island.py --system

Outputs to .build/dynamic-island/ (gitignored — NEVER commit Apple binaries):
    - .build/dynamic-island/MenuBarAgent.app
    - .build/dynamic-island/MenuBarAgent.module
    - .build/dynamic-island/dynamic-island.json
    - .build/dynamic-island/SHA256SUMS
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent / "_lib"
sys.path.insert(0, str(_LIB))

import dynamic_island as di  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--app",
        type=Path,
        help="path to an existing macOS 27.3 (26C62) MenuBarAgent.app bundle",
    )
    src.add_argument(
        "--system",
        action="store_true",
        help=f"read {di.SYSTEM_APP_PATH} from the local machine",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=_ROOT / ".build/dynamic-island",
        help="output directory (default: .build/dynamic-island)",
    )
    args = ap.parse_args()

    source_app = Path(di.SYSTEM_APP_PATH) if args.system else args.app
    manifest = di.build_bundle(source_app, args.output)
    out = args.output.expanduser().resolve()

    print(f"Built on-demand Dynamic Island bundle in {out}")
    print(f"  arch:         {manifest['arch']} (from {manifest['input_container']})")
    print(f"  CDHash:       {manifest['cdhash']}")
    print(f"  entitlements: {manifest['entitlement_count']} preserved (XML + DER, page_size={manifest['page_size']})")
    print(f"  trust module: {out / di.MODULE_NAME} ({manifest['trust_module_bytes']} B, sha256={manifest['trust_module_sha256'][:16]}...)")
    print("Next steps (zero seal break, 100% reversible):")
    print(f"  1. Copy {out / 'MenuBarAgent.app'} onto the tablet at {di.TARGET_DATA_PATH}")
    print(f"     and lock ownership/mode: sudo chown -R root:wheel /private/var/gaokun3 && sudo chmod -R go-w /private/var/gaokun3")
    print(f"  2. Pass --dynamic-island {out} to tools/build_kernel.py or tools/esp_export.py, and boot with gk-di=1.")
    print("  3. Roll back immediately at any time by removing gk-di=1 from boot-args.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
