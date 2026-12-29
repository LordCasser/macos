// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only lock-state-only AppleKeyStore helpers for gaokun3 (gk-aks-state=1|2).
// Strictly serves 5 read-only selectors (0, 7, 17, 31, 35) for device/system/session
// handles {0, -2, -3, -6}; zero key-wrapping, zero keybag mutations, zero writes.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace gaokun::aks_state {

inline constexpr uint32_t kSelOpenHandshake = 0;
inline constexpr uint32_t kSelLockState = 7;
inline constexpr uint32_t kSelDeviceState = 17;
inline constexpr uint32_t kSelGetConfiguration = 31;
inline constexpr uint32_t kSelExtendedDeviceState = 35;

inline constexpr uint64_t kUnlockedSinceBoot = 4;  // bit 2 = keybag_state_been_unlocked
inline constexpr uint32_t kLockStateUnlocked = 0;  // MobileKeyBag unlocked
inline constexpr uint32_t kLockStateDisabled = 3;  // MobileKeyBag disabled / no passcode

// Static read-only DER SET { SEQUENCE { UTF8String "gp", INTEGER 0 } }.
// MobileKeyBag maps wire key "gp" -> kMKBConfigGracePeriod ("GracePeriod" = 0),
// matching host macOS and preventing LockScreen.appex fetchDeviceGracePeriod() brk #0x1 traps.
inline constexpr uint8_t kDefaultConfigDer[11] = {
    0x31, 0x09,
    0x30, 0x07,
    0x0c, 0x02, 'g', 'p',
    0x02, 0x01, 0x00,
};

// Normalize a 64-bit IOKit scalar handle: accept only valid zero-extended uint32_t
// or sign-extended int32_t (rejects corrupt upper 32 bits aliasing valid handles).
inline bool normalizeHandle(uint64_t raw, int32_t &out) {
    const uint64_t hi = raw >> 32;
    if (hi != 0 && hi != 0xffffffffULL) return false;
    out = static_cast<int32_t>(static_cast<uint32_t>(raw));
    return !(hi == 0xffffffffULL && out >= 0);
}

// Strict handle allowlist for device/system/session lock-state queries:
//   0  = system/default handle
//  -2  = special/backup handle
//  -3  = device_keybag_handle
//  -6  = session_keybag_handle
// Everything else (including -1 bad_keybag_handle and per-user -uid such as -501)
// returns kIOReturnNotFound (0xe00002f0 -> MKB -8) so coreauthd/LocalAuthentication
// falls back cleanly to OpenDirectory/PAM and no nonexistent per-user SEP bag is claimed.
inline bool isAllowedStateHandle(uint64_t raw) {
    int32_t h = 0;
    if (!normalizeHandle(raw, h)) return false;
    return h == 0 || h == -2 || h == -3 || h == -6;
}

// Parse gk-aks-state boot argument:
//   0 (or absent / >2) -> disabled (rollback default)
//   1                  -> read-only lock-state mode, sls = 3 (no passcode / disabled)
//   2                  -> read-only lock-state mode, sls = 0 (unlocked diagnostic fallback)
inline uint32_t parseReadOnlyModeArg(bool present, uint32_t rawValue) {
    return (present && (rawValue == 1u || rawValue == 2u)) ? rawValue : 0u;
}

inline uint32_t lockStateForMode(uint32_t mode) {
    return mode == 2u ? kLockStateUnlocked : kLockStateDisabled;
}

// Balanced OOL IOMemoryDescriptor output writer.
// IOUserClient::is_io_connect_method() builds structureOutputDescriptor over the caller's
// virtual range with _wireCount == 0; calling writeBytes() without prepare()/complete()
// panics XNU ("IOGMD: not wired for the IODMACommand"). Always pair prepare/complete across
// all paths (including short writes and complete errors).
template <typename ArgsT>
inline IOReturn writeOutputBalanced(ArgsT *args, const uint8_t *data, size_t n) {
    if (!args || (!data && n != 0) || n > 0xffffffffULL) return kIOReturnBadArgument;
    if (args->structureOutputDescriptor) {
        if (n > args->structureOutputDescriptor->getLength()) return kIOReturnNoSpace;
        const IOReturn wireRc = args->structureOutputDescriptor->prepare(kIODirectionIn);
        if (wireRc != kIOReturnSuccess) return wireRc;
        const IOByteCount wrote = args->structureOutputDescriptor->writeBytes(0, data, n);
        const IOReturn completeRc = args->structureOutputDescriptor->complete(kIODirectionIn);
        if (wrote != n) return kIOReturnNoSpace;
        if (completeRc != kIOReturnSuccess) return completeRc;
        args->structureOutputDescriptorSize = static_cast<uint32_t>(n);
        return kIOReturnSuccess;
    }
    if (!args->structureOutput || n > args->structureOutputSize) return kIOReturnNoSpace;
    uint8_t *dst = static_cast<uint8_t *>(args->structureOutput);
    for (size_t i = 0; i < n; ++i) dst[i] = data[i];
    args->structureOutputSize = static_cast<uint32_t>(n);
    return kIOReturnSuccess;
}

// Strict 5-selector read-only dispatch for AppleKeyStoreUserClient::externalMethod().
// All other selectors (key wrapping, keybag create/load/unlock, aks_get_system, FileVault,
// assertions, cache flow, notifications) return kIOReturnUnsupported (0xe00002c7).
template <typename ArgsT, typename EncodeStateFn>
inline IOReturn dispatchReadOnlyMethod(uint32_t selector, ArgsT *args, uint32_t lockState,
                                       EncodeStateFn encodeState) {
    if (!args) return kIOReturnError;
    switch (selector) {
    case kSelOpenHandshake:
        if (args->scalarInputCount != 0 || args->structureInputSize != 0 ||
            args->structureInputDescriptor) {
            return kIOReturnBadArgument;
        }
        args->scalarOutputCount = 0;
        return kIOReturnSuccess;
    case kSelLockState:
        if (args->scalarInputCount != 1 || !args->scalarInput ||
            args->scalarOutputCount != 1 || !args->scalarOutput ||
            args->structureInputSize != 0 || args->structureInputDescriptor) {
            return kIOReturnBadArgument;
        }
        if (!isAllowedStateHandle(args->scalarInput[0])) {
            return kIOReturnNotFound;
        }
        args->scalarOutput[0] = kUnlockedSinceBoot;
        return kIOReturnSuccess;
    case kSelDeviceState:
    case kSelExtendedDeviceState: {
        if (args->scalarInputCount > 1 || args->scalarOutputCount != 0 ||
            args->structureInputSize != 0 || args->structureInputDescriptor) {
            return kIOReturnBadArgument;
        }
        if (args->scalarInputCount == 1) {
            if (!args->scalarInput) return kIOReturnBadArgument;
            if (!isAllowedStateHandle(args->scalarInput[0])) {
                return kIOReturnNotFound;
            }
        }
        uint8_t der[160];
        const size_t n = encodeState(der, sizeof(der), lockState);
        if (!n) return kIOReturnNoSpace;
        return writeOutputBalanced(args, der, n);
    }
    case kSelGetConfiguration:
        if (args->scalarInputCount != 1 || !args->scalarInput ||
            args->scalarOutputCount != 0 ||
            args->structureInputSize != 0 || args->structureInputDescriptor) {
            return kIOReturnBadArgument;
        }
        if (!isAllowedStateHandle(args->scalarInput[0])) {
            return kIOReturnNotFound;
        }
        return writeOutputBalanced(args, kDefaultConfigDer, sizeof(kDefaultConfigDer));
    default:
        return kIOReturnUnsupported;
    }
}

}  // namespace gaokun::aks_state
