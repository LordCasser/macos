# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests for the opt-in read-only AppleKeyStore lock-state mode (gk-aks-state)."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/_lib"))
import gaokun_aks_state as aks_state


class AksReadOnlyStateStaging(unittest.TestCase):
    def test_fail_closed_on_recipe_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            probe = out / "KeyStoreProbe.cpp"
            probe.write_text(aks_state.PROBE_LOCK_ANCHOR + "\n" + aks_state.PROBE_GATE_ANCHOR)
            drv = out / "src.cpp"
            drv.write_text("\n".join((
                aks_state.DRIVER_EXTERN_ANCHOR,
                aks_state.DRIVER_WRITEOUT_ANCHOR,
                aks_state.DRIVER_EXTMETHOD_ANCHOR,
                aks_state.DRIVER_OPEN_ANCHOR,
                aks_state.DRIVER_START_ANCHOR,
            )))
            for bad in (
                aks_state.OLD_SOURCE,
                aks_state.OLD_BUILD * 2 + aks_state.OLD_SOURCE,
                aks_state.OLD_BUILD,
                aks_state.OLD_BUILD + aks_state.OLD_SOURCE * 2,
            ):
                with self.assertRaises(ValueError):
                    aks_state.stage_readonly_aks(bad, out, drv)

    def test_fail_closed_on_source_anchor_drift(self):
        with self.assertRaises(ValueError):
            aks_state.patch_probe_source("// missing anchors")
        with self.assertRaises(ValueError):
            aks_state.patch_driver_source("// missing anchors")

    def test_stage_against_pinned_sources_if_present(self):
        probe_src = ROOT / ".build/src/UniXNU-sheng/package/KeyStoreProbe.cpp"
        driver_src = ROOT / ".build/src/UniXNU/drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp"
        if not probe_src.exists() or not driver_src.exists():
            self.skipTest("pinned .build/src sources not present")
        original_recipe = aks_state.OLD_BUILD + "\nsources = [" + aks_state.OLD_SOURCE + "]"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "KeyStoreProbe.cpp").write_text(probe_src.read_text())
            patched_recipe = aks_state.stage_readonly_aks(original_recipe, out, driver_src)
            compile(patched_recipe, "gaokun-bindings.py", "exec")
            self.assertNotIn(aks_state.OLD_BUILD, patched_recipe)
            self.assertNotIn(aks_state.OLD_SOURCE, patched_recipe)
            self.assertIn("check_object(", patched_recipe)
            self.assertIn("-Wframe-larger-than=4096", patched_recipe)

            staged_probe = (out / "KeyStoreProbe.cpp").read_text()
            self.assertIn('"gk-aks-state"', staged_probe)
            self.assertIn("native_aks_readonly_mode", staged_probe)
            self.assertIn("native_aks_readonly_lock_state", staged_probe)

            staged_driver = (out / "aks-state" / aks_state.DRIVER).read_text()
            self.assertIn('#include "GaokunKeyStoreState.inc"', staged_driver)
            self.assertIn("writeOutputBalanced(args, data, n)", staged_driver)
            self.assertNotIn("args->structureOutputDescriptor->writeBytes(0, data, n);", staged_driver)
            self.assertIn("dispatchReadOnlyMethod(", staged_driver)
            self.assertIn('"ReadOnlyLockStateOnly"', staged_driver)
            self.assertTrue((out / "aks-state" / aks_state.HELPER).is_file())


class AksStateDevicePackageOptions(unittest.TestCase):
    def test_device_package_whitelists_gk_aks_state_and_preserves_daily_budget(self):
        with tempfile.TemporaryDirectory() as work:
            layout = Path(work) / "layout.json"
            volumes = {k: str(uuid.uuid4()) for k in ("os", "data", "app", "systemos", "container")}
            layout.write_text(json.dumps(dict(volumes, bytes=4096)))
            env = dict(os.environ, GK3_OS="26C62", GK3_APFS_LAYOUT=str(layout))
            script = f"""
import sys, tomllib
from pathlib import Path
sys.path.insert(0, {str(ROOT / "tools/_lib")!r})
import device_package as package

assert package.AKS_STATE == "gk-aks-state"
assert package.AKS_STATE in package.EXPERIMENTS
assert package.AKS_STATE not in package.PROFILE

daily = Path({str(ROOT / "board/gaokun3/configs/rework-daily.args")!r}).read_text().strip()
base_eff = package.effective(daily)
assert package.AKS_STATE not in base_eff
base_menu = tomllib.loads(package.menu(single=True, flags=daily).decode())["entry"][0]["args"]
assert "gk-aks-state=" not in base_menu

for val in ("0", "1", "2"):
    tok = f"gk-aks-state={{val}}"
    assert package.options(tok)[package.AKS_STATE] == val
    flags = f"{{daily}} {{tok}}"
    eff = package.effective(flags)
    assert eff[package.AKS_STATE] == val
    assert package.effective(package.compact(package.expand(flags))) == eff
    menu_args = tomllib.loads(package.menu(single=True, flags=flags).decode())["entry"][0]["args"]
    assert len(menu_args.encode()) < 1024
    tokens = dict(t.partition("=")[::2] for t in menu_args.split())
    assert tokens[package.AKS_STATE] == val

for bad in (
    "gk-aks-state=3",
    "gk-aks-state=-1",
    "gk-aks-state=01",
    "gk-aks-state=abc",
    "gk-aks-state=",
    "gk-aks-state=1 gk-aks-state=2",
    "gk-aks-state=0 gk-aks-state=1",
):
    try:
        package.options(bad)
    except ValueError:
        pass
    else:
        raise AssertionError(f"expected rejection for {{bad!r}}")

try:
    package.menu("D38", flags="gk-aks-state=1")
except ValueError:
    pass
else:
    raise AssertionError("expected rejection of gk-aks-state on non-STABLE release D38")
"""
            subprocess.run([sys.executable, "-c", script], env=env, check=True)


if __name__ == "__main__":
    unittest.main()
