# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage the opt-in read-only lock-state AppleKeyStore patch in the build directory.

Never modifies pinned upstream submodules in .build/src; leaves --system-keychain
(tools/_lib/gaokun_aks.py) untouched.
"""
import shutil

from paths import ROOT

STATE_INC = ROOT / "board/gaokun3/package/GaokunKeyStoreState.inc"
DRIVER = "NativeKeyStoreEvents.cpp"
HELPER = "GaokunKeyStoreState.inc"

OLD_BUILD = """print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeKeyStoreEvents'], text=True), end='')
keyevents = ROOT / 'build/apple-key-store-state'"""
OLD_SOURCE = "ROOT / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',"
BUILD = """from kernel_target import check_object
keyevents = OUT / 'aks-state'
aks_obj = keyevents / 'NativeKeyStoreEvents.o'
compile_cpp(keyevents / 'NativeKeyStoreEvents.cpp', aks_obj,
            ['-Wno-incompatible-sysroot', '-mgeneral-regs-only', '-Os', '-fno-inline-functions', '-Wframe-larger-than=4096'])
check_object(aks_obj.read_bytes(), 'NativeKeyStoreEvents')"""

PROBE_LOCK_ANCHOR = """uint32_t native_aks_lock_state(void) {
    static int cached = -1;
    if (cached < 0) {
        unsigned value = 0;
        if (!PE_parse_boot_argn("aks-sls", &value, sizeof(value)) || value > 7) value = 0;
        cached = (int)value;
    }
    return (uint32_t)cached;
}"""

PROBE_LOCK_PATCHED = PROBE_LOCK_ANCHOR + """
static uint32_t gaokun_aks_state_arg(void) {
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (v < 0) {
        unsigned value = 0;
        if (!PE_parse_boot_argn("gk-aks-state", &value, sizeof(value)) || value > 2) value = 0;
        v = (int)value;
        __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
    }
    return (uint32_t)v;
}
bool native_aks_readonly_mode(void) {
    return gaokun_aks_state_arg() != 0 && !native_aks_state_enabled();
}
uint32_t native_aks_readonly_lock_state(void) {
    return gaokun_aks_state_arg() == 2 ? 0u : 3u;
}"""

PROBE_GATE_ANCHOR = """static void native_keyevents_probe(void) {
    unsigned enabled = 0, original = 0;
    if (!PE_parse_boot_argn("offline-key-events", &enabled, sizeof(enabled)) || enabled != 1 ||
        native_keyevents_stage) return;
    native_keyevents_stage = 1;
    PE_parse_boot_argn("offline-keystore", &original, sizeof(original));
    native_keyevents_status = kIOReturnNotPermitted;
    // An explicit plane requires a path without a second plane prefix.
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (!chosen) { native_keyevents_status = kIOReturnNoDevice; return; }
    OSData *data = chosen ? OSDynamicCast(OSData, chosen->getProperty("ephemeral-storage")) : nullptr;
    uint32_t ephemeral = 0;
    if (data && data->getLength() == sizeof(ephemeral))
        memcpy(&ephemeral, data->getBytesNoCopy(), sizeof(ephemeral));
    OSSafeReleaseNULL(chosen);
    // A persistent Data store (no ephemeral-storage) still has no SEP: aks keeps the owned service for it.
    if ((ephemeral != 1 && !native_aks_state_enabled()) || original) return;"""

PROBE_GATE_PATCHED = """static void native_keyevents_probe(void) {
    unsigned enabled = 0, original = 0;
    const bool readonly = native_aks_readonly_mode();
    if ((!readonly && (!PE_parse_boot_argn("offline-key-events", &enabled, sizeof(enabled)) || enabled != 1)) ||
        native_keyevents_stage) return;
    native_keyevents_stage = 1;
    PE_parse_boot_argn("offline-keystore", &original, sizeof(original));
    native_keyevents_status = kIOReturnNotPermitted;
    if (!readonly) {
        // An explicit plane requires a path without a second plane prefix.
        IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
        if (!chosen) { native_keyevents_status = kIOReturnNoDevice; return; }
        OSData *data = chosen ? OSDynamicCast(OSData, chosen->getProperty("ephemeral-storage")) : nullptr;
        uint32_t ephemeral = 0;
        if (data && data->getLength() == sizeof(ephemeral))
            memcpy(&ephemeral, data->getBytesNoCopy(), sizeof(ephemeral));
        OSSafeReleaseNULL(chosen);
        // A persistent Data store (no ephemeral-storage) still has no SEP: aks keeps the owned service for it.
        if ((ephemeral != 1 && !native_aks_state_enabled()) || original) return;
    } else if (original) {
        return;
    }"""

DRIVER_EXTERN_ANCHOR = """extern "C" bool native_aks_state_enabled(void);
extern "C" uint32_t native_aks_lock_state(void);"""

DRIVER_EXTERN_PATCHED = """#include "GaokunKeyStoreState.inc"
extern "C" bool native_aks_state_enabled(void);
extern "C" uint32_t native_aks_lock_state(void);
extern "C" bool native_aks_readonly_mode(void);
extern "C" uint32_t native_aks_readonly_lock_state(void);"""

DRIVER_WRITEOUT_ANCHOR = """IOReturn writeOutput(IOExternalMethodArguments *args, const uint8_t *data, size_t n) {
    if (args->structureOutputDescriptor) {
        if (n > args->structureOutputDescriptor->getLength()) return kIOReturnNoSpace;
        args->structureOutputDescriptor->writeBytes(0, data, n);
        args->structureOutputDescriptorSize = (uint32_t)n;
        return kIOReturnSuccess;
    }
    if (!args->structureOutput || n > args->structureOutputSize) return kIOReturnNoSpace;
    for (size_t i = 0; i < n; ++i) ((uint8_t *)args->structureOutput)[i] = data[i];
    args->structureOutputSize = (uint32_t)n;
    return kIOReturnSuccess;
}"""

DRIVER_WRITEOUT_PATCHED = """IOReturn writeOutput(IOExternalMethodArguments *args, const uint8_t *data, size_t n) {
    return gaokun::aks_state::writeOutputBalanced(args, data, n);
}"""

DRIVER_EXTMETHOD_ANCHOR = """    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
                            OSObject *, void *) override {
        IOReturn rc = kAksUnsupported;"""

DRIVER_EXTMETHOD_PATCHED = """    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
                            OSObject *, void *) override {
        if (native_aks_readonly_mode()) {
            const IOReturn rc = gaokun::aks_state::dispatchReadOnlyMethod(
                selector, args, native_aks_readonly_lock_state(), native_aks_encode_state);
            native_aks_call(selector, (int32_t)rc);
            return rc;
        }
        IOReturn rc = kAksUnsupported;"""

DRIVER_OPEN_ANCHOR = """        if (!native_aks_state_enabled() || !out) { native_keyevents_open_refused(); return kIOReturnNotReady; }"""

DRIVER_OPEN_PATCHED = """        if ((!native_aks_state_enabled() && !native_aks_readonly_mode()) || !out) {
            native_keyevents_open_refused();
            return kIOReturnNotReady;
        }"""

DRIVER_START_ANCHOR = """        if (!setProperty("NativeKeyStoreEvents", true) ||
            !setProperty("KeyOperationsAvailable", true)) {
            IOService::stop(provider);
            return false;
        }"""

DRIVER_START_PATCHED = """        if (!setProperty("NativeKeyStoreEvents", true)) {
            IOService::stop(provider);
            return false;
        }
        if (native_aks_readonly_mode()) {
            if (!setProperty("ReadOnlyLockStateOnly", true)) {
                IOService::stop(provider);
                return false;
            }
        } else if (!setProperty("KeyOperationsAvailable", true)) {
            IOService::stop(provider);
            return false;
        }"""


def _replace_once(text, old, new, label):
    if text.count(old) != 1:
        raise ValueError(f"unexpected AppleKeyStoreState anchor: {label}")
    return text.replace(old, new, 1)


def patch_probe_source(text):
    text = _replace_once(text, PROBE_LOCK_ANCHOR, PROBE_LOCK_PATCHED, "probe lock_state")
    text = _replace_once(text, PROBE_GATE_ANCHOR, PROBE_GATE_PATCHED, "probe gate")
    return text


def patch_driver_source(text):
    text = _replace_once(text, DRIVER_EXTERN_ANCHOR, DRIVER_EXTERN_PATCHED, "driver extern")
    text = _replace_once(text, DRIVER_WRITEOUT_ANCHOR, DRIVER_WRITEOUT_PATCHED, "driver writeOutput")
    text = _replace_once(text, DRIVER_EXTMETHOD_ANCHOR, DRIVER_EXTMETHOD_PATCHED, "driver externalMethod")
    text = _replace_once(text, DRIVER_OPEN_ANCHOR, DRIVER_OPEN_PATCHED, "driver open")
    text = _replace_once(text, DRIVER_START_ANCHOR, DRIVER_START_PATCHED, "driver start")
    return text


def stage_readonly_aks(recipe, out, driver_source):
    """Stage patched KeyStoreProbe.cpp + NativeKeyStoreEvents.cpp + GaokunKeyStoreState.inc."""
    if recipe.count(OLD_BUILD) != 1 or recipe.count(OLD_SOURCE) != 1:
        raise ValueError("unexpected AppleKeyStoreState recipe")
    probe = out / "KeyStoreProbe.cpp"
    probe_patched = patch_probe_source(probe.read_text())
    driver_patched = patch_driver_source(driver_source.read_text())

    staged = out / "aks-state"
    staged.mkdir(parents=True, exist_ok=True)
    probe.write_text(probe_patched)
    (staged / DRIVER).write_text(driver_patched)
    shutil.copyfile(STATE_INC, staged / HELPER)

    sources = f"keyevents / '{DRIVER}', keyevents / '{HELPER}',"
    return recipe.replace(OLD_BUILD, BUILD, 1).replace(OLD_SOURCE, sources, 1)
