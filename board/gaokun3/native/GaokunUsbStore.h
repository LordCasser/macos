// SPDX-License-Identifier: BSD-2-Clause-Patent
// GaokunUsbStore.h: Phase 1 external Type-C USB 3.x/2.0 BOT Shared.raw fallback
// for Huawei MateBook E Go (SC8280XP usb0 0x0a600000 / usb1 0x0a800000).
// Never touches internal usb2-mp (0x0a400000) or internal NVMe writes.
#pragma once
#include "GaokunNvmeGpt.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include <mach/vm_param.h>

namespace GaokunUsbStore {

constexpr uint32_t kAppsSmmuBase = 0x15000000U;
constexpr uint32_t kAppsSmmuMapBytes = 0x2000U;
constexpr uint32_t kAppsSmmuCbBase = 0x15080000U;
constexpr uint32_t kGccBase = 0x00100000U;
constexpr uint32_t kGccMapBytes = 0xac000U;
constexpr uint32_t kDwc3MapBytes = 0x10000U;

constexpr size_t kUsbArenaBytes = 256U * 1024U;
constexpr uint32_t kUsbMaxDataBytes = 64U * 1024U;
constexpr uint32_t kUsbQueuePages = 13U;

constexpr uint32_t kXhciOpUsbCmd = 0x00U;
constexpr uint32_t kXhciOpUsbSts = 0x04U;
constexpr uint32_t kXhciOpPageSize = 0x08U;
constexpr uint32_t kXhciOpCrcr = 0x18U;
constexpr uint32_t kXhciOpDcbaap = 0x30U;
constexpr uint32_t kXhciOpConfig = 0x38U;
constexpr uint32_t kXhciCmdRs = 1U << 0;
constexpr uint32_t kXhciCmdHcrst = 1U << 1;
constexpr uint32_t kXhciStsHch = 1U << 0;
constexpr uint32_t kXhciStsCnr = 1U << 11;

constexpr uint32_t kXhciIrImod = 0x04U;
constexpr uint32_t kXhciIrErstSz = 0x08U;
constexpr uint32_t kXhciIrErstBa = 0x10U;
constexpr uint32_t kXhciIrErdp = 0x18U;

constexpr uint32_t kPortCcs = 1U << 0;
constexpr uint32_t kPortPed = 1U << 1;
constexpr uint32_t kPortPr = 1U << 4;
constexpr uint32_t kPortPp = 1U << 9;
constexpr uint32_t kPortCsc = 1U << 17;
constexpr uint32_t kPortPec = 1U << 18;
constexpr uint32_t kPortWrc = 1U << 19;
constexpr uint32_t kPortOcc = 1U << 20;
constexpr uint32_t kPortPrc = 1U << 21;
constexpr uint32_t kPortPlc = 1U << 22;
constexpr uint32_t kPortCec = 1U << 23;
constexpr uint32_t kPortWpr = 1U << 31;
constexpr uint32_t kPortChangeBits = kPortCsc | kPortPec | kPortWrc | kPortOcc | kPortPrc | kPortPlc | kPortCec;
constexpr uint32_t kPortRwMask = ~(kPortPed | kPortPr | kPortWpr | kPortChangeBits);

constexpr uint32_t kTrbSize = 16U;
constexpr uint32_t kCmdRingTrbs = 64U;
constexpr uint32_t kEventRingTrbs = 128U;
constexpr uint32_t kEpRingTrbs = 64U;
constexpr uint32_t kMaxDci = 32U;
constexpr uint32_t kMaxDeferredEvents = 32U;
constexpr uint32_t kMaxHubDepth = 2U;

constexpr uint32_t kTrbNormal = 1U;
constexpr uint32_t kTrbSetup = 2U;
constexpr uint32_t kTrbData = 3U;
constexpr uint32_t kTrbStatus = 4U;
constexpr uint32_t kTrbLink = 6U;
constexpr uint32_t kTrbEnableSlot = 9U;
constexpr uint32_t kTrbDisableSlot = 10U;
constexpr uint32_t kTrbAddressDevice = 11U;
constexpr uint32_t kTrbConfigureEndpoint = 12U;
constexpr uint32_t kTrbEvaluateContext = 13U;
constexpr uint32_t kTrbResetEndpoint = 14U;
constexpr uint32_t kTrbSetTrDequeue = 16U;
constexpr uint32_t kTrbTransferEvent = 32U;
constexpr uint32_t kTrbCommandCompletion = 33U;

constexpr uint32_t kXhciCompSuccess = 1U;
constexpr uint32_t kXhciCompStall = 6U;
constexpr uint32_t kXhciCompShortPacket = 13U;

struct PortSpec {
    const char *name;
    uint32_t dwc3Base;
    uint32_t gccBlock;
    uint16_t sid;
};
constexpr PortSpec kExternalPorts[2] = {
    {"usb0-c0", 0x0a600000U, 0x0f000U, 0x0820U},
    {"usb1-c1", 0x0a800000U, 0x10000U, 0x0860U},
};

inline uint32_t portscOff(uint32_t port) { return 0x400U + 0x10U * (port - 1U); }
inline uint32_t portpmscOff(uint32_t port) { return 0x404U + 0x10U * (port - 1U); }

inline uint32_t mmioRd32(uintptr_t addr) {
    const uint32_t v = *reinterpret_cast<volatile const uint32_t *>(addr);
    __asm__ volatile("dsb ld" ::: "memory");
    return v;
}
inline void mmioWr32(uintptr_t addr, uint32_t val) {
    __asm__ volatile("dmb oshst" ::: "memory");
    *reinterpret_cast<volatile uint32_t *>(addr) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}
inline void mmioWr64(uintptr_t addr, uint64_t val) {
    mmioWr32(addr, static_cast<uint32_t>(val));
    mmioWr32(addr + 4U, static_cast<uint32_t>(val >> 32));
}
inline void mmioWr64HighFirst(uintptr_t addr, uint64_t val) {
    mmioWr32(addr + 4U, static_cast<uint32_t>(val >> 32));
    mmioWr32(addr, static_cast<uint32_t>(val));
}
inline void dmaBarrier() { __asm__ volatile("dsb sy" ::: "memory"); }
inline bool &usbArenaCacheableStorage() {
    static bool v = false;
    return v;
}
inline bool isUsbArenaCacheable() {
    return __atomic_load_n(&usbArenaCacheableStorage(), __ATOMIC_ACQUIRE);
}
inline void setUsbArenaCacheable(bool v) {
    __atomic_store_n(&usbArenaCacheableStorage(), v, __ATOMIC_RELEASE);
}
inline void dmaCleanRange(const void *ptr, size_t bytes) {
    if (!isUsbArenaCacheable() || !ptr || !bytes) {
        dmaBarrier();
        return;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(ptr) & ~uintptr_t(63U);
    const uintptr_t end = (reinterpret_cast<uintptr_t>(ptr) + bytes + 63U) & ~uintptr_t(63U);
    for (uintptr_t at = start; at < end; at += 64U) {
        __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
    }
    dmaBarrier();
}
inline void dmaInvalRange(const void *ptr, size_t bytes) {
    if (!isUsbArenaCacheable() || !ptr || !bytes) {
        dmaBarrier();
        return;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(ptr) & ~uintptr_t(63U);
    const uintptr_t end = (reinterpret_cast<uintptr_t>(ptr) + bytes + 63U) & ~uintptr_t(63U);
    for (uintptr_t at = start; at < end; at += 64U) {
        __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
    }
    dmaBarrier();
}

inline void delayUs(uint64_t us) {
    if (us >= 1000ULL) {
        IOSleep(static_cast<unsigned>(us / 1000ULL));
        us %= 1000ULL;
    }
    if (us) IODelay(static_cast<unsigned>(us));
}
inline uint64_t nowUs() {
    uint64_t ticks = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    return (ticks / 96ULL) * 5ULL + ((ticks % 96ULL) * 5ULL) / 96ULL;
}

inline void dmaZero(void *dst, size_t n) {
    void *const base = dst;
    const size_t total = n;
    uintptr_t p = reinterpret_cast<uintptr_t>(dst);
    while (n > 0 && (p & 7U) != 0U) {
        *reinterpret_cast<volatile uint8_t *>(p++) = 0U;
        --n;
    }
    while (n >= 8U) {
        *reinterpret_cast<volatile uint64_t *>(p) = 0ULL;
        p += 8U;
        n -= 8U;
    }
    while (n > 0) {
        *reinterpret_cast<volatile uint8_t *>(p++) = 0U;
        --n;
    }
    dmaCleanRange(base, total);
}
inline void dmaToDev(void *dstDma, const void *srcHeap, size_t n) {
    void *const base = dstDma;
    const size_t total = n;
    uintptr_t d = reinterpret_cast<uintptr_t>(dstDma);
    const auto *s = static_cast<const uint8_t *>(srcHeap);
    while (n > 0 && (d & 7U) != 0U) {
        *reinterpret_cast<volatile uint8_t *>(d++) = *s++;
        --n;
    }
    while (n >= 8U) {
        uint64_t w = 0ULL;
        memcpy(&w, s, sizeof(w));
        *reinterpret_cast<volatile uint64_t *>(d) = w;
        d += 8U;
        s += 8U;
        n -= 8U;
    }
    while (n > 0) {
        *reinterpret_cast<volatile uint8_t *>(d++) = *s++;
        --n;
    }
    dmaCleanRange(base, total);
}
inline void dmaFromDev(void *dstHeap, const void *srcDma, size_t n) {
    dmaInvalRange(srcDma, n);
    auto *d = static_cast<uint8_t *>(dstHeap);
    uintptr_t s = reinterpret_cast<uintptr_t>(srcDma);
    while (n > 0 && (s & 7U) != 0U) {
        *d++ = *reinterpret_cast<volatile const uint8_t *>(s++);
        --n;
    }
    while (n >= 8U) {
        const uint64_t w = *reinterpret_cast<volatile const uint64_t *>(s);
        memcpy(d, &w, sizeof(w));
        d += 8U;
        s += 8U;
        n -= 8U;
    }
    while (n > 0) {
        *d++ = *reinterpret_cast<volatile const uint8_t *>(s++);
        --n;
    }
}
inline void dmaDevToDev(void *dstDma, const void *srcDma, size_t n) {
    dmaInvalRange(srcDma, n);
    auto *d = static_cast<volatile uint8_t *>(dstDma);
    const auto *s = static_cast<volatile const uint8_t *>(srcDma);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    dmaCleanRange(dstDma, n);
}

inline uint16_t rdLe16(const uint8_t *p) {
    return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}
inline uint32_t rdLe32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t rdLe64(const uint8_t *p) {
    return uint64_t(rdLe32(p)) | (uint64_t(rdLe32(p + 4U)) << 32);
}
inline void wrLe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}
inline void wrLe64(uint8_t *p, uint64_t v) {
    wrLe32(p, static_cast<uint32_t>(v));
    wrLe32(p + 4U, static_cast<uint32_t>(v >> 32));
}
inline uint32_t rdBe32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t rdBe64(const uint8_t *p) {
    return (uint64_t(rdBe32(p)) << 32) | uint64_t(rdBe32(p + 4));
}
inline void wrLe32Vol(volatile uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline bool ensureUsbSmmuL1Table(uint64_t *outPhys) {
    static IOBufferMemoryDescriptor *sL1Mem = nullptr;
    static uint64_t sL1Phys = 0ULL;
    if (sL1Mem && sL1Phys) {
        *outPhys = sL1Phys;
        return true;
    }
    const IOOptionBits tOpts = IOOptionBits(kIODirectionInOut) | kIOMemoryPhysicallyContiguous;
    IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::withOptions(tOpts, 4096U, 4096U);
    uint64_t pa = 0ULL;
    if (mem && mem->prepare() == kIOReturnSuccess) {
        pa = mem->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    }
    if (!mem || !pa || (pa & 4095ULL) != 0ULL || pa >= (1ULL << 36)) {
        if (mem) mem->release();
        return false;
    }
    auto *l1 = static_cast<uint64_t *>(mem->getBytesNoCopy());
    if (!l1) {
        mem->complete();
        mem->release();
        return false;
    }
    for (unsigned i = 0; i < 512U; ++i) l1[i] = 0ULL;
    // Hardware-verified on GK-W7X BIOS 9.01 (GaokunMpCheck.cpp CB100):
    // 1 GiB L1 Stage-1 blocks covering 2..64 GiB DRAM, AF=1, SH=ISH(3), AP=RW(1), Attr0.
    for (uint64_t i = 2ULL; i < 64ULL; ++i) {
        l1[i] = (i << 30) | (1ULL << 10) | (3ULL << 8) | (1ULL << 6) | 1ULL;
    }
    for (uintptr_t at = reinterpret_cast<uintptr_t>(l1);
         at < reinterpret_cast<uintptr_t>(l1) + 4096U;
         at += 64U) {
        __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
    }
    dmaBarrier();
    sL1Mem = mem;
    sL1Phys = pa;
    *outPhys = pa;
    return true;
}

inline void xhciQuiesceBeforeSmmuSwitch(uintptr_t base) {
    const uint32_t gsnpsid = mmioRd32(base + 0xc120U);
    if (gsnpsid == UINT32_MAX) return;
    const uint32_t cap = mmioRd32(base);
    const uint32_t capLen = cap & 0xffU;
    if (cap == UINT32_MAX || capLen < 0x20U || capLen > 0x100U) return;
    const uint32_t hcc1 = mmioRd32(base + 0x10U);
    const uint32_t xecp = (hcc1 >> 16) * 4U;
    if (xecp >= 0x40U && xecp + 8U <= 0x8000U) {
        const uint32_t leg = mmioRd32(base + xecp);
        if (leg != UINT32_MAX && (leg & 0xffU) == 1U) {
            mmioWr32(base + xecp, leg | (1U << 24));
            for (unsigned t = 0; t < 200U; ++t) {
                if ((mmioRd32(base + xecp) & (1U << 16)) == 0U) break;
                delayUs(1000ULL);
            }
        }
    }
    const uintptr_t op = base + capLen;
    if ((mmioRd32(op + kXhciOpUsbSts) & kXhciStsHch) == 0U) {
        mmioWr32(op + kXhciOpUsbCmd, mmioRd32(op + kXhciOpUsbCmd) & ~(kXhciCmdRs | (1U << 2)));
        const uint64_t deadline = nowUs() + 500000ULL;
        while (nowUs() < deadline && (mmioRd32(op + kXhciOpUsbSts) & kXhciStsHch) == 0U) {
            delayUs(100ULL);
        }
    }
}

// Saved pre-probe APPS_SMMU state so a probed USB-C port that does not contain
// Shared.raw can be cleanly handed back to GaokunCover's native AppleUSBXHCI bring-up.
struct SmmuGrant {
    bool active = false;
    bool createdSmr = false;
    uint32_t slot = 0U;
    uint32_t cb = 0U;
    uint32_t oldSmr = 0U;
    uint32_t oldS2cr = 0U;
    uint32_t oldCbar = 0U;
    uint32_t oldCba2r = 0U;
};

inline void releaseAppsSmmuUsb(const SmmuGrant &grant) {
    if (!grant.active) return;

    IODeviceMemory *mem = IODeviceMemory::withRange(kAppsSmmuBase, kAppsSmmuMapBytes);
    if (!mem) return;
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map || !map->getVirtualAddress()) {
        if (map) map->release();
        return;
    }
    const uintptr_t gr = map->getVirtualAddress();

    // Caller must quiesce & HCRST xHCI first so no DMA is in flight.
    if (grant.createdSmr) {
        mmioWr32(gr + 0x800U + 4U * grant.slot, grant.oldSmr);
    }
    mmioWr32(gr + 0xc00U + 4U * grant.slot, grant.oldS2cr);
    dmaBarrier();

    IODeviceMemory *cbMem = IODeviceMemory::withRange(kAppsSmmuCbBase + grant.cb * 0x1000U, 0x1000U);
    IOMemoryMap *cbMap = cbMem ? cbMem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (cbMem) cbMem->release();
    if (cbMap && cbMap->getVirtualAddress()) {
        const uintptr_t cbVa = cbMap->getVirtualAddress();
        mmioWr32(cbVa + 0x00U, 0U);                 // SCTLR off
        dmaBarrier();
        mmioWr32(cbVa + 0x610U, 0U);                // TLBIASID(0)
        mmioWr32(cbVa + 0x7f0U, 0U);                // TLBSYNC
        for (unsigned t = 0; t < 1000U && (mmioRd32(cbVa + 0x7f4U) & 1U) != 0U; ++t) {
            IODelay(10U);
        }
        mmioWr32(cbVa + 0x58U, UINT32_MAX);         // Clear CB_FSR
        dmaBarrier();
    }
    if (cbMap) cbMap->release();

    mmioWr32(gr + 0x1000U + 4U * grant.cb, grant.oldCbar);
    mmioWr32(gr + 0x1800U + 4U * grant.cb, grant.oldCba2r);
    dmaBarrier();
    map->release();
}

inline bool ensureAppsSmmuUsbUnlocked(const PortSpec &spec,
                                      bool *outCoherentStage1,
                                      SmmuGrant *outGrant = nullptr) {
    if (outCoherentStage1) *outCoherentStage1 = false;
    if (outGrant) *outGrant = SmmuGrant{};
    constexpr uint32_t kCbFaultBits = 0xc00001feU;
    IODeviceMemory *mem = IODeviceMemory::withRange(kAppsSmmuBase, kAppsSmmuMapBytes);
    if (!mem) return false;
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map || !map->getVirtualAddress()) {
        if (map) map->release();
        return false;
    }
    const uintptr_t gr = map->getVirtualAddress();
    const uint32_t cr0 = mmioRd32(gr + 0x00U);
    const uint32_t id0 = mmioRd32(gr + 0x20U);
    const uint32_t id1 = mmioRd32(gr + 0x24U);
    const uint32_t id2 = mmioRd32(gr + 0x28U);
    if (cr0 == UINT32_MAX || id0 == UINT32_MAX || id1 == UINT32_MAX || id2 == UINT32_MAX) {
        map->release();
        return false;
    }
    if ((cr0 & 1U) != 0U) {  // CLIENTPD == 1
        map->release();
        return true;
    }
    if ((cr0 & (1U << 3)) != 0U) {  // EXIDS unsupported
        map->release();
        return false;
    }
    const uint32_t groups = id0 & 0xffU;
    const uint32_t banks = id1 & 0xffU;
    if (!groups || groups > 256U || banks <= 101U || banks > 128U) {
        map->release();
        return false;
    }

    // Reserve CB0..97 (firmware low/mid CBs), CB100 (exclusively for GaokunMpCheck
    // internal 12d1:10b8 cover), and CB121..127 (firmware high banks / CB126 Stage-2).
    bool usedCb[128] = {};
    for (uint32_t b = 0U; b <= 97U; ++b) usedCb[b] = true;
    usedCb[100] = true;
    for (uint32_t b = 121U; b < 128U; ++b) usedCb[b] = true;

    int32_t matchSlot = -1;
    int32_t freeSlot = -1;
    for (uint32_t i = 0U; i < groups; ++i) {
        const uint32_t smr = mmioRd32(gr + 0x800U + 4U * i);
        if (smr == UINT32_MAX) {
            map->release();
            return false;
        }
        if ((smr & (1U << 31)) == 0U) {
            if (freeSlot < 0) freeSlot = static_cast<int32_t>(i);
            continue;
        }
        const uint32_t s2cr = mmioRd32(gr + 0xc00U + 4U * i);
        if (((s2cr >> 16) & 3U) == 0U && (s2cr & 0xffU) < 128U) {
            usedCb[s2cr & 0xffU] = true;
        }
        const uint32_t mask = (smr >> 16) & 0x7fffU;
        const uint32_t id = smr & 0x7fffU;
        if (((id ^ spec.sid) & ~mask) != 0U) continue;
        // Never touch an SMR rule that could overlap internal usb2-mp (SID 0x0800).
        if (((id ^ 0x0800U) & ~mask) == 0U) {
            map->release();
            return false;
        }
        matchSlot = static_cast<int32_t>(i);
    }

    for (uint32_t b = 0U; b < banks; ++b) {
        const uint32_t cbar = mmioRd32(gr + 0x1000U + 4U * b);
        if (cbar == UINT32_MAX) {
            map->release();
            return false;
        }
        if (((cbar >> 16) & 3U) == 3U) {
            const uint32_t next = (cbar >> 8) & 0xffU;
            if (next < 128U) usedCb[next] = true;
        }
    }

    if (matchSlot >= 0) {
        const uint32_t s2cr = mmioRd32(gr + 0xc00U + 4U * uint32_t(matchSlot));
        const uint32_t type = (s2cr >> 16) & 3U;
        const uint32_t cb = s2cr & 0xffU;
        if (type == 1U) {  // Already S2CR.TYPE == BYPASS
            map->release();
            return true;
        }
        if (type == 0U && cb < banks) {
            const uint32_t cbar = mmioRd32(gr + 0x1000U + 4U * cb);
            const uint32_t cba2r = mmioRd32(gr + 0x1800U + 4U * cb);
            IODeviceMemory *cbMem = IODeviceMemory::withRange(kAppsSmmuCbBase + cb * 0x1000U, 0x1000U);
            IOMemoryMap *cbMap = cbMem ? cbMem->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly) : nullptr;
            if (cbMem) cbMem->release();
            if (cbMap && cbMap->getVirtualAddress()) {
                const uint32_t sctlr = mmioRd32(cbMap->getVirtualAddress() + 0x00U);
                const uint32_t fsr = mmioRd32(cbMap->getVirtualAddress() + 0x58U);
                cbMap->release();
                if (cb >= 98U && cb <= 120U && cb != 100U &&
                    (sctlr & 1U) != 0U && (fsr & kCbFaultBits) == 0U) {
                    if (outCoherentStage1) *outCoherentStage1 = true;
                    map->release();
                    return true;
                }
                if (((cbar >> 16) & 3U) == 1U && (cba2r & 1U) != 0U &&
                    (sctlr & 1U) == 0U && (fsr & kCbFaultBits) == 0U) {
                    map->release();
                    return true;
                }
            } else if (cbMap) {
                cbMap->release();
            }
        }
    } else {
        if ((cr0 & (1U << 10)) == 0U) {  // USFCFG == 0 -> unmatched bypass
            map->release();
            return true;
        }
        if (freeSlot < 0) {
            map->release();
            return false;
        }
    }

    uint64_t l1Phys = 0ULL;
    if (!ensureUsbSmmuL1Table(&l1Phys)) {
        map->release();
        return false;
    }

    const uint32_t maxCb = (banks < 121U) ? banks : 121U;
    const uint32_t oas = (id2 >> 4) & 0xfU;
    for (uint32_t cb = 98U; cb < maxCb; ++cb) {
        if (usedCb[cb]) continue;
        // Pre-filter in GR1 BEFORE mapping the CB page: only probe free NS Stage-1
        // fault banks (CBAR.TYPE == 2, VMID == 0 — exact GK-W7X CB100 signature),
        // never dormant TZ/QHEE Stage-2 (TYPE == 0) or nested (TYPE == 3) banks.
        const uint32_t oldCbar = mmioRd32(gr + 0x1000U + 4U * cb);
        if (oldCbar == UINT32_MAX || ((oldCbar >> 16) & 3U) != 2U || (oldCbar & 0xffU) != 0U) {
            continue;
        }
        const uint32_t oldCba2r = mmioRd32(gr + 0x1800U + 4U * cb);
        if (oldCba2r == UINT32_MAX) continue;

        IODeviceMemory *cbMem = IODeviceMemory::withRange(kAppsSmmuCbBase + cb * 0x1000U, 0x1000U);
        IOMemoryMap *cbMap = cbMem ? cbMem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (cbMem) cbMem->release();
        if (!cbMap || !cbMap->getVirtualAddress()) {
            if (cbMap) cbMap->release();
            continue;
        }
        const uintptr_t cbVa = cbMap->getVirtualAddress();
        const uint32_t preSctlr = mmioRd32(cbVa + 0x00U);
        const uint32_t preFsr = mmioRd32(cbVa + 0x58U);
        // Reject RAZ/WI XPU-masked windows (preSctlr == 0 && preFsr == 0) as well as enabled/faulted banks.
        if (preSctlr == UINT32_MAX || preFsr == UINT32_MAX ||
            (preSctlr == 0U && preFsr == 0U) ||
            (preSctlr & 1U) != 0U || (preFsr & kCbFaultBits) != 0U) {
            cbMap->release();
            continue;
        }

        // Program Stage-1 WB-ISH identity map (exact PR #5 CB100 sequence, no global TLB writes).
        mmioWr32(cbVa + 0x00U, 0U);
        mmioWr32(gr + 0x1800U + 4U * cb, 1U);       // CBA2R = VA64
        mmioWr32(gr + 0x1000U + 4U * cb, 0x1f300U); // CBAR = S1_TRANS_S2_BYPASS
        mmioWr32(cbVa + 0x10U, (7U << 15) | oas);   // TCR2: SEP=7, PASize=oas
        mmioWr32(cbVa + 0x30U, 28U | (1U << 8) | (1U << 10) | (3U << 12) | (1U << 23));
        mmioWr32(cbVa + 0x20U, static_cast<uint32_t>(l1Phys));
        mmioWr32(cbVa + 0x24U, static_cast<uint32_t>(l1Phys >> 32));
        mmioWr32(cbVa + 0x28U, 0U);
        mmioWr32(cbVa + 0x2cU, 0U);
        mmioWr32(cbVa + 0x38U, 0x000000ffU);        // MAIR0: Attr0 = 0xFF Normal WB RA/WA
        mmioWr32(cbVa + 0x3cU, 0U);
        mmioWr32(cbVa + 0x610U, 0U);                // TLBIASID(0)
        mmioWr32(cbVa + 0x7f0U, 0U);                // TLBSYNC
        for (unsigned t = 0; t < 1000U && (mmioRd32(cbVa + 0x7f4U) & 1U) != 0U; ++t) {
            IODelay(10U);
        }
        mmioWr32(cbVa + 0x58U, UINT32_MAX);         // Clear CB_FSR
        mmioWr32(cbVa + 0x00U, 0x1027U);            // SCTLR: M|TRE|AFE|CFRE|ASIDPNE

        const uint32_t rbSctlr = mmioRd32(cbVa + 0x00U);
        const uint32_t rbFsr = mmioRd32(cbVa + 0x58U);
        if ((rbSctlr & 1U) == 0U || (rbFsr & kCbFaultBits) != 0U) {
            mmioWr32(cbVa + 0x00U, 0U);
            mmioWr32(gr + 0x1000U + 4U * cb, oldCbar);
            mmioWr32(gr + 0x1800U + 4U * cb, oldCba2r);
            cbMap->release();
            continue;
        }

        const uint32_t slot = static_cast<uint32_t>(matchSlot >= 0 ? matchSlot : freeSlot);
        const uint32_t oldSmr = mmioRd32(gr + 0x800U + 4U * slot);
        const uint32_t oldS2cr = mmioRd32(gr + 0xc00U + 4U * slot);
        mmioWr32(gr + 0xc00U + 4U * slot, cb);
        if (matchSlot < 0) {
            mmioWr32(gr + 0x800U + 4U * slot, (1U << 31) | uint32_t(spec.sid));
        }
        const uint32_t rbS2cr = mmioRd32(gr + 0xc00U + 4U * slot);
        const uint32_t gfsr = mmioRd32(gr + 0x48U);
        if ((rbS2cr & 0x300ffU) != cb) {
            if (matchSlot < 0) mmioWr32(gr + 0x800U + 4U * slot, oldSmr);
            mmioWr32(gr + 0xc00U + 4U * slot, oldS2cr);
            mmioWr32(cbVa + 0x00U, 0U);
            mmioWr32(gr + 0x1000U + 4U * cb, oldCbar);
            mmioWr32(gr + 0x1800U + 4U * cb, oldCba2r);
            cbMap->release();
            continue;
        }
        if (outGrant) {
            outGrant->active = true;
            outGrant->createdSmr = (matchSlot < 0);
            outGrant->slot = slot;
            outGrant->cb = cb;
            outGrant->oldSmr = oldSmr;
            outGrant->oldS2cr = oldS2cr;
            outGrant->oldCbar = oldCbar;
            outGrant->oldCba2r = oldCba2r;
        }
        printf("[GAOKUN-USB-STORE] %s SID 0x%x armed APPS_SMMU CB%u slot=%u sctlr=0x%x gfsr=0x%x\n",
               spec.name, spec.sid, cb, slot, rbSctlr, gfsr);
        cbMap->release();
        map->release();
        if (outCoherentStage1) *outCoherentStage1 = true;
        return true;
    }

    map->release();
    return false;
}

inline bool ensureGccUsbClocked(const PortSpec &spec) {
    IODeviceMemory *mem = IODeviceMemory::withRange(kGccBase, kGccMapBytes);
    if (!mem) return false;
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map || !map->getVirtualAddress()) {
        if (map) map->release();
        return false;
    }
    const uintptr_t gcc = map->getVirtualAddress();
    const uint32_t gdscr = mmioRd32(gcc + spec.gccBlock + 4U);
    if (gdscr == UINT32_MAX || (gdscr & (1U << 31)) == 0U) {
        map->release();
        return false;
    }
    const uint32_t cbcrs[9] = {
        0x5d000U, 0x5d01cU, 0x5d020U, 0x5d024U,
        spec.gccBlock + 0x10U, spec.gccBlock + 0x18U, spec.gccBlock + 0x1cU,
        spec.gccBlock + 0x80U, spec.gccBlock + 0x84U,
    };
    for (uint32_t off : cbcrs) {
        const uint32_t v = mmioRd32(gcc + off);
        if ((v & 1U) == 0U) mmioWr32(gcc + off, v | 1U);
    }
    bool ready = false;
    for (unsigned tries = 0; tries < 500U; ++tries) {
        bool allOn = true;
        for (uint32_t off : cbcrs) {
            if ((mmioRd32(gcc + off) & (1U << 31)) != 0U) {
                allOn = false;
                break;
            }
        }
        if (allOn) {
            ready = true;
            break;
        }
        IODelay(10U);
    }
    map->release();
    return ready;
}

inline void dwc3HostQuirks(uintptr_t base) {
    // Clear SUSPHY/ENBLSLPM/PHYSOFTRST on USB2 & USB3, assert DISRXDETINP3, ensure PRTCAP_HOST.
    const uint32_t u2 = mmioRd32(base + 0xc200U);
    const uint32_t u2Clear = (1U << 31) | (1U << 6) | (1U << 8);
    if ((u2 & u2Clear) != 0U) mmioWr32(base + 0xc200U, u2 & ~u2Clear);

    const uint32_t pipe = mmioRd32(base + 0xc2c0U);
    const uint32_t pipeClear = (1U << 31) | (1U << 17) | (1U << 18);
    const uint32_t pipeWant = (pipe & ~pipeClear) | (1U << 28);
    if (pipeWant != pipe) mmioWr32(base + 0xc2c0U, pipeWant);

    uint32_t gctl = mmioRd32(base + 0xc110U);
    if ((gctl & (1U << 11)) != 0U || ((gctl >> 12) & 3U) != 1U) {
        gctl = (gctl & ~((1U << 11) | (3U << 12))) | (1U << 12);
        mmioWr32(base + 0xc110U, gctl);
        IOSleep(10);
    }
}

struct Ring {
    uint8_t *base;
    uint32_t count;
    uint32_t index;
    uint32_t cycle;
};

struct Event {
    uint64_t parameter;
    uint32_t status;
    uint32_t control;
    uint32_t type;
    uint32_t code;
};

struct Device {
    uint32_t slot;
    uint32_t rootPort;
    uint32_t routeString;
    uint32_t speed;
    uint32_t packet0;
    uint32_t ttHubSlot;
    uint32_t ttPortNum;
    uint8_t *deviceContext;
    uint8_t *inputContext;
    Ring ep[kMaxDci];
};

struct Controller {
    uintptr_t base;
    uintptr_t op;
    uintptr_t runtime;
    uintptr_t db;
    uintptr_t ir0;
    uint32_t maxSlots;
    uint32_t maxPorts;
    uint32_t contextSize;
    uint32_t pageSize;
    uint32_t scratchpads;
    uint32_t ac64;

    uint8_t *dma;
    uint64_t dmaBusBase;
    uint64_t dmaSize;
    uint64_t dmaUsed;

    volatile uint64_t *dcbaa;
    Ring cmd;
    uint8_t *event;
    uint8_t *erst;
    uint32_t eventIndex;
    uint32_t eventCycle;
    Event deferred[kMaxDeferredEvents];
    uint32_t deferredCount;
};

constexpr uint32_t kMaxFileExtents = 64U;
constexpr uint64_t kVgptDataLba = 2048ULL;

struct FileExtent {
    uint64_t physLba512;
    uint64_t count512;
};

struct Engine {
    Controller xhci;
    Device dev;
    uint8_t *cbwDma;
    uint8_t *cswDma;
    uint8_t *dataDma;
    uint8_t *ctrlScratchDma;
    uint8_t *cfgScratchHeap;
    uint8_t *rmwScratchHeap;
    uint32_t outDci;
    uint32_t inDci;
    uint32_t tag;
    uint32_t sectorSize;
    uint64_t sectors;
    bool useCdb16;

    bool vgptActive;
    bool vgptHasEsp;
    uint32_t fileExtentCount;
    uint64_t vgptTotalBlocks;
    uint64_t espPhysStart512;
    uint64_t espCount512;
    uint64_t espVirtStart512;
    FileExtent fileExtents[kMaxFileExtents];
    uint8_t vgptMbr[512];
    uint8_t vgptPriHdr[512];
    uint8_t vgptBakHdr[512];
    uint8_t vgptEntry0[512];
};

inline uint64_t dmaAddr(const Controller *x, const void *ptr) {
    return x->dmaBusBase + static_cast<uint64_t>(static_cast<const uint8_t *>(ptr) - x->dma);
}

inline uint8_t *xhciAlloc(Controller *x, uint64_t size, uint64_t align) {
    const uint64_t off = (x->dmaUsed + align - 1ULL) & ~(align - 1ULL);
    if (off > x->dmaSize || size > x->dmaSize - off) return nullptr;
    x->dmaUsed = off + size;
    dmaZero(x->dma + off, static_cast<size_t>(size));
    return x->dma + off;
}

inline void writeTrb(uint8_t *slot, uint64_t param, uint32_t status, uint32_t control) {
    auto *w = reinterpret_cast<volatile uint32_t *>(slot);
    w[0] = static_cast<uint32_t>(param);
    w[1] = static_cast<uint32_t>(param >> 32);
    w[2] = status;
    dmaCleanRange(slot, kTrbSize);
    w[3] = control;
    dmaCleanRange(slot, kTrbSize);
}

inline void ringInit(Controller *x, Ring *r, uint8_t *base, uint32_t count) {
    r->base = base;
    r->count = count;
    r->index = 0U;
    r->cycle = 1U;
    dmaZero(base, static_cast<size_t>(count) * kTrbSize);
    writeTrb(base + (count - 1U) * kTrbSize, dmaAddr(x, base), 0U, (kTrbLink << 10) | (1U << 1) | 1U);
}

inline void forgetDeferred(Controller *x, const uint8_t *slot) {
    const uint64_t pa = dmaAddr(x, slot);
    uint32_t kept = 0U;
    for (uint32_t i = 0; i < x->deferredCount; ++i) {
        const Event &e = x->deferred[i];
        if (e.parameter == pa && (e.type == kTrbTransferEvent || e.type == kTrbCommandCompletion)) continue;
        x->deferred[kept++] = e;
    }
    x->deferredCount = kept;
}

inline uint8_t *ringPush(Controller *x, Ring *r, uint64_t param, uint32_t status, uint32_t control) {
    uint8_t *slot = r->base + r->index * kTrbSize;
    writeTrb(slot, param, status, (control & ~1U) | r->cycle);
    r->index++;
    if (r->index == r->count - 1U) {
        writeTrb(r->base + (r->count - 1U) * kTrbSize, dmaAddr(x, r->base), 0U,
                 (kTrbLink << 10) | (1U << 1) | r->cycle);
        r->index = 0U;
        r->cycle ^= 1U;
    }
    forgetDeferred(x, slot);
    return slot;
}

inline bool xhciPoll(Controller *x, Event *ev) {
    const auto *trb = reinterpret_cast<volatile const uint32_t *>(x->event + x->eventIndex * kTrbSize);
    dmaInvalRange(const_cast<const void *>(static_cast<const volatile void *>(trb)), kTrbSize);
    const uint32_t control = trb[3];
    if ((control & 1U) != x->eventCycle) return false;
    __asm__ volatile("dmb oshld" ::: "memory");
    ev->parameter = uint64_t(trb[0]) | (uint64_t(trb[1]) << 32);
    ev->status = trb[2];
    ev->control = control;
    ev->type = (control >> 10) & 0x3fU;
    ev->code = (ev->status >> 24) & 0xffU;
    x->eventIndex++;
    if (x->eventIndex == kEventRingTrbs) {
        x->eventIndex = 0U;
        x->eventCycle ^= 1U;
    }
    mmioWr64(x->ir0 + kXhciIrErdp, dmaAddr(x, x->event + x->eventIndex * kTrbSize) | (1ULL << 3));
    return true;
}

inline void deferEvent(Controller *x, const Event &ev) {
    if (x->deferredCount < kMaxDeferredEvents) {
        x->deferred[x->deferredCount++] = ev;
        return;
    }
    for (uint32_t i = 1; i < kMaxDeferredEvents; ++i) x->deferred[i - 1U] = x->deferred[i];
    x->deferred[kMaxDeferredEvents - 1U] = ev;
}

inline bool takeDeferred(Controller *x, uint32_t type, uint64_t trbPa, Event *out) {
    for (uint32_t i = 0; i < x->deferredCount; ++i) {
        if (x->deferred[i].type != type || x->deferred[i].parameter != trbPa) continue;
        *out = x->deferred[i];
        for (uint32_t k = i + 1U; k < x->deferredCount; ++k) x->deferred[k - 1U] = x->deferred[k];
        x->deferredCount--;
        return true;
    }
    return false;
}

inline bool awaitEvent(Controller *x, uint32_t type, uint64_t trbPa, Event *out, uint32_t timeoutMs) {
    if (takeDeferred(x, type, trbPa, out)) return true;
    const uint64_t start = nowUs();
    const uint64_t deadline = start + uint64_t(timeoutMs) * 1000ULL;
    Event ev = {};
    do {
        while (xhciPoll(x, &ev)) {
            if (ev.type == type && ev.parameter == trbPa) {
                *out = ev;
                return true;
            }
            deferEvent(x, ev);
        }
        if (!timeoutMs) break;
        const uint64_t elapsed = nowUs() - start;
        if (elapsed < 80ULL) __asm__ volatile("yield");
        else delayUs(elapsed < 2500ULL ? 10ULL : 50ULL);
    } while (nowUs() < deadline);
    return false;
}

inline bool xhciCommand(Controller *x, uint64_t param, uint32_t control, Event *out, uint32_t timeoutMs) {
    uint8_t *slot = ringPush(x, &x->cmd, param, 0U, control);
    mmioWr32(x->db, 0U);
    if (!awaitEvent(x, kTrbCommandCompletion, dmaAddr(x, slot), out, timeoutMs)) return false;
    return out->code == kXhciCompSuccess;
}

inline bool waitOpBits(Controller *x, uint32_t off, uint32_t mask, uint32_t want, uint32_t timeoutMs) {
    const uint64_t deadline = nowUs() + uint64_t(timeoutMs) * 1000ULL;
    do {
        if ((mmioRd32(x->op + off) & mask) == want) return true;
        delayUs(100ULL);
    } while (nowUs() < deadline);
    return false;
}

inline void xhciStop(Controller *x) {
    if (!x->base || !x->op) return;
    if ((mmioRd32(x->op + kXhciOpUsbSts) & kXhciStsHch) == 0U) {
        mmioWr32(x->op + kXhciOpUsbCmd, mmioRd32(x->op + kXhciOpUsbCmd) & ~kXhciCmdRs);
        (void)waitOpBits(x, kXhciOpUsbSts, kXhciStsHch, kXhciStsHch, 500U);
    }
    mmioWr64(x->op + kXhciOpCrcr, 0ULL);
    mmioWr64(x->op + kXhciOpDcbaap, 0ULL);
}

inline bool xhciInit(Controller *x, uintptr_t base, uint8_t *dma, uint64_t dmaBusBase, uint64_t dmaSize) {
    bzero(x, sizeof(*x));
    x->base = base;
    x->dma = dma;
    x->dmaBusBase = dmaBusBase;
    x->dmaSize = dmaSize;

    const uint32_t cap = mmioRd32(base);
    const uint32_t capLen = cap & 0xffU;
    const uint32_t hcs1 = mmioRd32(base + 0x04U);
    const uint32_t hcs2 = mmioRd32(base + 0x08U);
    const uint32_t hcc1 = mmioRd32(base + 0x10U);
    x->op = base + capLen;
    x->runtime = base + (mmioRd32(base + 0x18U) & ~0x1fU);
    x->db = base + (mmioRd32(base + 0x14U) & ~0x3U);
    x->ir0 = x->runtime + 0x20U;
    x->maxSlots = hcs1 & 0xffU;
    x->maxPorts = (hcs1 >> 24) & 0xffU;
    x->contextSize = ((hcc1 >> 2) & 1U) ? 64U : 32U;
    x->ac64 = hcc1 & 1U;
    x->scratchpads = (((hcs2 >> 21) & 0x1fU) << 5) | ((hcs2 >> 27) & 0x1fU);
    if (capLen < 0x20U || !x->maxSlots || !x->maxPorts || !x->ac64 ||
        (x->runtime - base) > 0x7fc0U || (x->db - base + 4U * x->maxSlots) > 0x7ffcU ||
        (x->op - base + portscOff(x->maxPorts)) > 0x7ffcU ||
        !dma || !dmaSize || (dmaBusBase & 4095ULL) != 0ULL ||
        (dmaBusBase + dmaSize) > (1ULL << 36)) {
        return false;
    }
    if ((mmioRd32(x->op + kXhciOpUsbSts) & kXhciStsHch) == 0U) {
        mmioWr32(x->op + kXhciOpUsbCmd, mmioRd32(x->op + kXhciOpUsbCmd) & ~kXhciCmdRs);
        if (!waitOpBits(x, kXhciOpUsbSts, kXhciStsHch, kXhciStsHch, 2000U)) return false;
    }
    mmioWr32(x->op + kXhciOpUsbCmd, kXhciCmdHcrst);
    if (!waitOpBits(x, kXhciOpUsbCmd, kXhciCmdHcrst, 0U, 2000U)) return false;
    if (!waitOpBits(x, kXhciOpUsbSts, kXhciStsCnr, 0U, 2000U)) return false;
    if ((mmioRd32(x->op + kXhciOpPageSize) & 1U) == 0U) return false;
    x->pageSize = 4096U;
    dwc3HostQuirks(base);

    x->dmaUsed = 0ULL;
    x->dcbaa = reinterpret_cast<volatile uint64_t *>(xhciAlloc(x, uint64_t(x->maxSlots + 1U) * 8ULL, 64ULL));
    uint8_t *cmdRing = xhciAlloc(x, uint64_t(kCmdRingTrbs) * kTrbSize, 64ULL);
    x->event = xhciAlloc(x, uint64_t(kEventRingTrbs) * kTrbSize, 64ULL);
    x->erst = xhciAlloc(x, 16ULL, 64ULL);
    if (!x->dcbaa || !cmdRing || !x->event || !x->erst) return false;

    if (x->scratchpads) {
        auto *arr = reinterpret_cast<volatile uint64_t *>(xhciAlloc(x, uint64_t(x->scratchpads) * 8ULL, 64ULL));
        if (!arr) return false;
        for (uint32_t n = 0; n < x->scratchpads; ++n) {
            uint8_t *pg = xhciAlloc(x, x->pageSize, x->pageSize);
            if (!pg) return false;
            arr[n] = dmaAddr(x, pg);
        }
        dmaCleanRange(const_cast<uint64_t *>(arr), static_cast<size_t>(x->scratchpads) * 8U);
        x->dcbaa[0] = dmaAddr(x, const_cast<uint64_t *>(arr));
    }

    ringInit(x, &x->cmd, cmdRing, kCmdRingTrbs);
    x->eventIndex = 0U;
    x->eventCycle = 1U;
    x->deferredCount = 0U;

    *reinterpret_cast<volatile uint64_t *>(x->erst) = dmaAddr(x, x->event);
    reinterpret_cast<volatile uint32_t *>(x->erst)[2] = kEventRingTrbs;
    reinterpret_cast<volatile uint32_t *>(x->erst)[3] = 0U;
    dmaCleanRange(x->erst, 16U);
    dmaCleanRange(const_cast<uint64_t *>(x->dcbaa), static_cast<size_t>(x->maxSlots + 1U) * 8U);

    mmioWr64(x->op + kXhciOpDcbaap, dmaAddr(x, const_cast<uint64_t *>(x->dcbaa)));
    mmioWr32(x->op + kXhciOpConfig, x->maxSlots);
    mmioWr64(x->op + kXhciOpCrcr, dmaAddr(x, x->cmd.base) | 1ULL);
    mmioWr32(x->ir0 + kXhciIrErstSz, 1U);
    mmioWr64(x->ir0 + kXhciIrErdp, dmaAddr(x, x->event));
    mmioWr64HighFirst(x->ir0 + kXhciIrErstBa, dmaAddr(x, x->erst));
    mmioWr32(x->ir0 + kXhciIrImod, 0U);

    mmioWr32(x->op + kXhciOpUsbCmd, mmioRd32(x->op + kXhciOpUsbCmd) | kXhciCmdRs);
    return waitOpBits(x, kXhciOpUsbSts, kXhciStsHch, 0U, 2000U);
}

inline uint32_t portSc(Controller *x, uint32_t port) { return mmioRd32(x->op + portscOff(port)); }
inline void portScWrite(Controller *x, uint32_t port, uint32_t bits) {
    mmioWr32(x->op + portscOff(port), (portSc(x, port) & kPortRwMask) | bits);
}

inline bool resetRootPort(Controller *x, uint32_t port, uint32_t rstBit, uint32_t doneBit) {
    portScWrite(x, port, kPortChangeBits);
    portScWrite(x, port, rstBit);
    const uint64_t deadline = nowUs() + 1500000ULL;
    while (nowUs() < deadline) {
        const uint32_t st = portSc(x, port);
        const uint32_t ready = doneBit | kPortCcs | kPortPed;
        if ((st & (rstBit | ready)) == ready) return true;
        delayUs(1000ULL);
    }
    return false;
}

inline bool prepareRootPort(Controller *x, uint32_t port) {
    const uint32_t st = portSc(x, port);
    if ((st & kPortCcs) == 0U) return false;
    const bool ss = ((st >> 10) & 0xfU) >= 4U;
    if (ss || port >= 2U) {
        const uint32_t pmsc = mmioRd32(x->op + portpmscOff(port));
        if ((pmsc & 0xffffU) != 0U) mmioWr32(x->op + portpmscOff(port), pmsc & ~0xffffU);
    }
    const bool u0Ready = ss && ((st & kPortPed) != 0U) && (((st >> 5) & 0xfU) == 0U);
    if (!u0Ready) {
        if (!resetRootPort(x, port, kPortPr, kPortPrc) &&
            (!(ss || port >= 2U) || !resetRootPort(x, port, kPortWpr, kPortWrc))) {
            return false;
        }
    }
    portScWrite(x, port, kPortChangeBits);
    Event ev = {};
    while (xhciPoll(x, &ev)) deferEvent(x, ev);
    if ((portSc(x, port) & kPortPed) == 0U) return false;
    if (ss || port >= 2U) {
        const uint32_t pmsc = mmioRd32(x->op + portpmscOff(port));
        mmioWr32(x->op + portpmscOff(port), pmsc & ~0xffffU);
    }
    if (!u0Ready) delayUs(50000ULL);
    return true;
}

inline uint8_t *inCtxSlot(Controller *x, Device *d, uint32_t dci) {
    return d->inputContext + x->contextSize * (dci + 1U);
}

inline void disableSlot(Controller *x, Device *d) {
    if (!d->slot) return;
    Event ev = {};
    (void)xhciCommand(x, 0ULL, (kTrbDisableSlot << 10) | (d->slot << 24), &ev, 500U);
    x->dcbaa[d->slot] = 0ULL;
    dmaCleanRange(const_cast<uint64_t *>(&x->dcbaa[d->slot]), 8U);
    d->slot = 0U;
}

inline bool addressDevice(Controller *x, Device *d, uint32_t rootPort, uint32_t route,
                          uint32_t speed, uint32_t ttSlot, uint32_t ttPort) {
    bzero(d, sizeof(*d));
    d->rootPort = rootPort;
    d->routeString = route & 0xfffffU;
    d->speed = speed & 0xfU;
    d->ttHubSlot = ttSlot;
    d->ttPortNum = ttPort;

    Event ev = {};
    if (!xhciCommand(x, 0ULL, kTrbEnableSlot << 10, &ev, 1000U)) return false;
    d->slot = (ev.control >> 24) & 0xffU;
    if (!d->slot || d->slot > x->maxSlots) return false;

    d->deviceContext = xhciAlloc(x, uint64_t(x->contextSize) * 32ULL, 64ULL);
    d->inputContext = xhciAlloc(x, uint64_t(x->contextSize) * 33ULL, 64ULL);
    uint8_t *ep0 = xhciAlloc(x, uint64_t(kEpRingTrbs) * kTrbSize, 64ULL);
    if (!d->deviceContext || !d->inputContext || !ep0) {
        disableSlot(x, d);
        return false;
    }
    ringInit(x, &d->ep[1], ep0, kEpRingTrbs);
    d->packet0 = (d->speed >= 4U) ? 512U : (d->speed == 3U ? 64U : 8U);

    auto *ctrl = reinterpret_cast<volatile uint32_t *>(d->inputContext);
    ctrl[0] = 0U;
    ctrl[1] = 0x3U;

    auto *slot = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, 0U));
    slot[0] = d->routeString | (d->speed << 20) | (1U << 27);
    slot[1] = (rootPort & 0xffU) << 16;
    slot[2] = (ttSlot & 0xffU) | ((ttPort & 0xffU) << 8);
    slot[3] = 0U;

    auto *ep = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, 1U));
    const uint64_t ep0Pa = dmaAddr(x, d->ep[1].base);
    ep[0] = 0U;
    ep[1] = (3U << 1) | (4U << 3) | (d->packet0 << 16);
    ep[2] = static_cast<uint32_t>(ep0Pa) | 1U;
    ep[3] = static_cast<uint32_t>(ep0Pa >> 32);
    ep[4] = 8U;
    dmaCleanRange(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);

    x->dcbaa[d->slot] = dmaAddr(x, d->deviceContext);
    dmaCleanRange(const_cast<uint64_t *>(&x->dcbaa[d->slot]), 8U);

    if (!xhciCommand(x, dmaAddr(x, d->inputContext),
                     (kTrbAddressDevice << 10) | (d->slot << 24), &ev, 2000U)) {
        disableSlot(x, d);
        return false;
    }
    return true;
}

inline int controlTransfer(Controller *x, Device *d, uint32_t reqType, uint32_t req,
                           uint32_t val, uint32_t idx, uint8_t *dmaBuf, uint32_t len, uint32_t timeoutMs) {
    const uint32_t dirIn = reqType & 0x80U;
    const uint32_t trt = len ? (dirIn ? 3U : 2U) : 0U;
    const uint64_t setup = uint64_t(reqType & 0xffU) |
                           (uint64_t(req & 0xffU) << 8) |
                           (uint64_t(val & 0xffffU) << 16) |
                           (uint64_t(idx & 0xffffU) << 32) |
                           (uint64_t(len & 0xffffU) << 48);

    (void)ringPush(x, &d->ep[1], setup, 8U, (kTrbSetup << 10) | (trt << 16) | (1U << 6));
    if (len) {
        if (dirIn) dmaInvalRange(dmaBuf, len);
        else dmaCleanRange(dmaBuf, len);
        (void)ringPush(x, &d->ep[1], dmaAddr(x, dmaBuf), len,
                       (kTrbData << 10) | (dirIn ? (1U << 16) : 0U));
    }
    uint8_t *last = ringPush(x, &d->ep[1], 0ULL, 0U,
                             (kTrbStatus << 10) | (dirIn ? 0U : (1U << 16)) | (1U << 5));
    mmioWr32(x->db + 4U * d->slot, 1U);

    Event ev = {};
    if (!awaitEvent(x, kTrbTransferEvent, dmaAddr(x, last), &ev, timeoutMs)) return -1;
    if (ev.code != kXhciCompSuccess && ev.code != kXhciCompShortPacket) {
        if (ev.code == kXhciCompStall) {
            Event cmdEv = {};
            (void)xhciCommand(x, 0ULL, (kTrbResetEndpoint << 10) | (d->slot << 24) | (1U << 16), &cmdEv, 500U);
            const uint64_t deq = dmaAddr(x, d->ep[1].base + d->ep[1].index * kTrbSize) | d->ep[1].cycle;
            (void)xhciCommand(x, deq, (kTrbSetTrDequeue << 10) | (d->slot << 24) | (1U << 16), &cmdEv, 500U);
        }
        return -2 - static_cast<int>(ev.code);
    }
    return static_cast<int>(len - (ev.status & 0xffffffU));
}

inline bool updateEp0MaxPkt(Controller *x, Device *d, uint32_t pkt0) {
    if (!pkt0 || pkt0 == d->packet0) return true;
    d->packet0 = pkt0;
    dmaZero(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    auto *ctrl = reinterpret_cast<volatile uint32_t *>(d->inputContext);
    ctrl[0] = 0U;
    ctrl[1] = 1U << 1;
    dmaDevToDev(inCtxSlot(x, d, 1U), d->deviceContext + x->contextSize, x->contextSize);
    auto *ep = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, 1U));
    ep[1] = (ep[1] & 0x0000ffffU) | (pkt0 << 16);
    dmaCleanRange(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    Event ev = {};
    return xhciCommand(x, dmaAddr(x, d->inputContext),
                       (kTrbEvaluateContext << 10) | (d->slot << 24), &ev, 1000U);
}

inline bool configureHubSlot(Controller *x, Device *d, uint32_t numPorts, uint32_t ttThink) {
    dmaZero(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    auto *ctrl = reinterpret_cast<volatile uint32_t *>(d->inputContext);
    ctrl[0] = 0U;
    ctrl[1] = 1U;
    dmaDevToDev(inCtxSlot(x, d, 0U), d->deviceContext, 32U);
    auto *slot = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, 0U));
    slot[0] |= 1U << 26;
    slot[1] = (slot[1] & 0x00ffffffU) | ((numPorts & 0xffU) << 24);
    if (d->speed == 3U) slot[2] = (slot[2] & ~(3U << 16)) | ((ttThink & 3U) << 16);
    dmaCleanRange(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    Event ev = {};
    return xhciCommand(x, dmaAddr(x, d->inputContext),
                       (kTrbConfigureEndpoint << 10) | (d->slot << 24), &ev, 1500U);
}

inline bool configureBulkEps(Controller *x, Device *d, const uint32_t dci[2],
                             const uint32_t maxPkt[2], const uint32_t burst[2]) {
    static constexpr uint32_t kEpType[2] = {2U, 6U};
    dmaZero(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    uint32_t addMask = 1U;
    uint32_t highest = 1U;
    for (uint32_t i = 0; i < 2U; ++i) {
        if (!dci[i] || dci[i] >= kMaxDci) return false;
        addMask |= 1U << dci[i];
        if (dci[i] > highest) highest = dci[i];
        uint8_t *ring = xhciAlloc(x, uint64_t(kEpRingTrbs) * kTrbSize, 64ULL);
        if (!ring) return false;
        ringInit(x, &d->ep[dci[i]], ring, kEpRingTrbs);
        const uint64_t ringPa = dmaAddr(x, ring);
        auto *ep = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, dci[i]));
        ep[0] = 0U;
        ep[1] = (3U << 1) | (kEpType[i] << 3) | ((burst[i] & 0xfU) << 8) | (maxPkt[i] << 16);
        ep[2] = static_cast<uint32_t>(ringPa) | 1U;
        ep[3] = static_cast<uint32_t>(ringPa >> 32);
        ep[4] = maxPkt[i];
    }
    auto *ctrl = reinterpret_cast<volatile uint32_t *>(d->inputContext);
    ctrl[0] = 0U;
    ctrl[1] = addMask;
    dmaDevToDev(inCtxSlot(x, d, 0U), d->deviceContext, 32U);
    auto *slot = reinterpret_cast<volatile uint32_t *>(inCtxSlot(x, d, 0U));
    slot[0] = (slot[0] & 0x07ffffffU) | (highest << 27);
    dmaCleanRange(d->inputContext, static_cast<size_t>(x->contextSize) * 33U);
    Event ev = {};
    return xhciCommand(x, dmaAddr(x, d->inputContext),
                       (kTrbConfigureEndpoint << 10) | (d->slot << 24), &ev, 2000U);
}

inline void recoverBulkEp(Controller *x, Device *d, uint32_t dci) {
    Event cmdEv = {};
    (void)xhciCommand(x, 0ULL, (kTrbResetEndpoint << 10) | (d->slot << 24) | (dci << 16), &cmdEv, 1000U);
    const uint64_t deq = dmaAddr(x, d->ep[dci].base + d->ep[dci].index * kTrbSize) | d->ep[dci].cycle;
    (void)xhciCommand(x, deq, (kTrbSetTrDequeue << 10) | (d->slot << 24) | (dci << 16), &cmdEv, 1000U);
    const uint32_t epAddr = (dci >> 1) | ((dci & 1U) ? 0x80U : 0x00U);
    (void)controlTransfer(x, d, 0x02U, 1U, 0U, epAddr, nullptr, 0U, 1000U);
}

inline int bulkTransfer(Controller *x, Device *d, uint32_t dci, uint8_t *dmaBuf,
                        uint32_t bytes, uint32_t timeoutMs, bool *outStalled) {
    if (outStalled) *outStalled = false;
    if (!dci || dci >= kMaxDci || !d->ep[dci].base) return -1;
    if ((dci & 1U) != 0U) dmaInvalRange(dmaBuf, bytes);
    else dmaCleanRange(dmaBuf, bytes);
    uint8_t *slot = ringPush(x, &d->ep[dci], dmaAddr(x, dmaBuf), bytes,
                             (kTrbNormal << 10) | (1U << 5) | (1U << 2));
    mmioWr32(x->db + 4U * d->slot, dci);

    Event ev = {};
    if (!awaitEvent(x, kTrbTransferEvent, dmaAddr(x, slot), &ev, timeoutMs)) return -1;
    if (ev.code != kXhciCompSuccess && ev.code != kXhciCompShortPacket) {
        if (ev.code == kXhciCompStall) {
            if (outStalled) *outStalled = true;
            recoverBulkEp(x, d, dci);
        }
        return -1;
    }
    return static_cast<int>(bytes - (ev.status & 0xffffffU));
}

inline uint32_t parseSsBurst(const uint8_t *tail, uint32_t rem, uint32_t speed, uint32_t maxPkt) {
    if (speed < 4U || maxPkt != 1024U) return 0U;
    for (uint32_t at = 0; at + 2U <= rem;) {
        const uint8_t sz = tail[at];
        const uint8_t ty = tail[at + 1U];
        if (sz < 2U || sz > rem - at || ty == 4U || ty == 5U) break;
        if (ty == 0x30U && sz >= 6U) return tail[at + 2U] & 0xfU;
        at += sz;
    }
    return 0U;
}

inline int botCommand(Engine *m, const uint8_t *cdb, uint8_t cdbLen, uint32_t dataBytes,
                      bool isInput, uint32_t timeoutMs = 4000U) {
    if (!cdb || cdbLen == 0U || cdbLen > 16U) return -1;
    dmaZero(m->cbwDma, 31U);
    auto *cbw = reinterpret_cast<volatile uint8_t *>(m->cbwDma);
    wrLe32Vol(cbw + 0U, 0x43425355U);
    const uint32_t tag = ++m->tag;
    wrLe32Vol(cbw + 4U, tag);
    wrLe32Vol(cbw + 8U, dataBytes);
    cbw[12] = (dataBytes && isInput) ? 0x80U : 0x00U;
    cbw[13] = 0U;
    cbw[14] = cdbLen;
    for (uint8_t i = 0; i < cdbLen; ++i) cbw[15U + i] = cdb[i];
    dmaBarrier();

    bool stalled = false;
    if (bulkTransfer(&m->xhci, &m->dev, m->outDci, m->cbwDma, 31U, 2000U, &stalled) != 31) return -1;

    int moved = 0;
    bool dataStalled = false;
    if (dataBytes > 0U) {
        moved = bulkTransfer(&m->xhci, &m->dev, isInput ? m->inDci : m->outDci,
                             m->dataDma, dataBytes, timeoutMs, &dataStalled);
        if (moved < 0 && !dataStalled) return -1;
    }

    dmaZero(m->cswDma, 16U);
    bool cswStalled = false;
    int cswLen = bulkTransfer(&m->xhci, &m->dev, m->inDci, m->cswDma, 13U, 2000U, &cswStalled);
    if (cswLen < 0 && cswStalled) {
        cswLen = bulkTransfer(&m->xhci, &m->dev, m->inDci, m->cswDma, 13U, 2000U, &cswStalled);
    }
    if (cswLen != 13) return -1;

    uint8_t csw[13] = {};
    dmaFromDev(csw, m->cswDma, sizeof(csw));
    if (rdLe32(csw) != 0x53425355U || rdLe32(csw + 4U) != tag) return -1;
    if (csw[12] != 0U) return (csw[12] == 1U) ? 1 : -1;
    if (dataStalled) return -1;
    return (static_cast<uint32_t>(moved) == dataBytes && rdLe32(csw + 8U) == 0U) ? 0 : -1;
}

inline bool scsiInit(Engine *m) {
    const uint8_t inq[6] = {0x12U, 0U, 0U, 0U, 36U, 0U};
    (void)botCommand(m, inq, sizeof(inq), 36U, true, 2000U);

    const uint8_t tur[6] = {0x00U, 0U, 0U, 0U, 0U, 0U};
    const uint8_t sense[6] = {0x03U, 0U, 0U, 0U, 18U, 0U};
    bool ready = false;
    for (unsigned attempt = 0; attempt < 15U; ++attempt) {
        const int rc = botCommand(m, tur, sizeof(tur), 0U, false, 2000U);
        if (rc == 0) {
            ready = true;
            break;
        }
        if (rc < 0) return false;
        (void)botCommand(m, sense, sizeof(sense), 18U, true, 2000U);
        delayUs(150000ULL);
    }
    if (!ready) return false;

    const uint8_t cap10Cdb[10] = {0x25U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    int capRc = botCommand(m, cap10Cdb, sizeof(cap10Cdb), 8U, true, 3000U);
    if (capRc == 1) {
        (void)botCommand(m, sense, sizeof(sense), 18U, true, 2000U);
        capRc = botCommand(m, cap10Cdb, sizeof(cap10Cdb), 8U, true, 3000U);
    }
    if (capRc != 0) return false;

    uint8_t cap10[8] = {};
    dmaFromDev(cap10, m->dataDma, sizeof(cap10));
    const uint32_t last32 = rdBe32(cap10);
    uint32_t blockLen = rdBe32(cap10 + 4U);
    uint64_t last64 = last32;
    m->useCdb16 = false;
    if (last32 == 0xffffffffU) {
        const uint8_t cap16Cdb[16] = {0x9eU, 0x10U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 32U, 0U, 0U};
        if (botCommand(m, cap16Cdb, sizeof(cap16Cdb), 32U, true, 3000U) != 0) return false;
        uint8_t cap16[32] = {};
        dmaFromDev(cap16, m->dataDma, sizeof(cap16));
        last64 = rdBe64(cap16);
        blockLen = rdBe32(cap16 + 8U);
        m->useCdb16 = true;
    }
    if ((blockLen != 512U && blockLen != 4096U) || last64 == UINT64_MAX) return false;
    m->sectorSize = blockLen;
    m->sectors = last64 + 1ULL;
    return m->sectors > 0ULL;
}

inline bool attachBotOrHub(Engine *m, const Device &cand, uint32_t depth) {
    Controller *x = &m->xhci;
    Device dev = cand;

    if (controlTransfer(x, &dev, 0x80U, 6U, 0x0100U, 0U, m->ctrlScratchDma, 8U, 2000U) != 8) return false;
    uint8_t devDesc[18] = {};
    dmaFromDev(devDesc, m->ctrlScratchDma, 8U);
    const uint32_t realPkt0 = (dev.speed >= 4U) ? 512U : (devDesc[7] >= 8U ? uint32_t(devDesc[7]) : dev.packet0);
    if (!updateEp0MaxPkt(x, &dev, realPkt0)) return false;

    if (controlTransfer(x, &dev, 0x80U, 6U, 0x0100U, 0U, m->ctrlScratchDma, 18U, 2000U) != 18) return false;
    dmaFromDev(devDesc, m->ctrlScratchDma, 18U);
    const uint8_t devClass = devDesc[4];

    if (controlTransfer(x, &dev, 0x80U, 6U, 0x0200U, 0U, m->ctrlScratchDma, 9U, 2000U) != 9) return false;
    uint8_t cfgHdr[9] = {};
    dmaFromDev(cfgHdr, m->ctrlScratchDma, 9U);
    const uint32_t totalLen = uint32_t(cfgHdr[2]) | (uint32_t(cfgHdr[3]) << 8);
    if (totalLen < 9U || totalLen > 4096U) return false;
    if (controlTransfer(x, &dev, 0x80U, 6U, 0x0200U, 0U, m->dataDma, totalLen, 2000U) != static_cast<int>(totalLen)) {
        return false;
    }
    uint8_t *cfg = m->cfgScratchHeap;
    dmaFromDev(cfg, m->dataDma, totalLen);
    const uint8_t cfgVal = cfg[5];
    if (!cfgVal) return false;

    bool foundBot = false;
    bool isHub = (devClass == 0x09U);
    uint8_t botIf = 0U, botAlt = 0U;
    uint32_t botDci[2] = {0U, 0U}, botPkt[2] = {0U, 0U}, botBurst[2] = {0U, 0U};
    bool inBot = false;
    uint8_t curIf = 0U, curAlt = 0U;
    uint32_t curDci[2] = {0U, 0U}, curPkt[2] = {0U, 0U}, curBurst[2] = {0U, 0U};
    uint8_t altCnt[32] = {};

    for (uint32_t at = 0; at + 2U <= totalLen;) {
        const uint8_t sz = cfg[at];
        const uint8_t ty = cfg[at + 1U];
        if (sz < 2U || sz > totalLen - at) break;
        if (ty == 4U && sz >= 9U) {
            const uint8_t ifNum = cfg[at + 2U];
            const uint8_t alt = cfg[at + 3U];
            const uint8_t cls = cfg[at + 5U];
            const uint8_t sub = cfg[at + 6U];
            const uint8_t proto = cfg[at + 7U];
            if (ifNum < 32U && altCnt[ifNum] < 255U) altCnt[ifNum]++;
            if (cls == 0x09U) isHub = true;
            if (!foundBot) {
                inBot = (cls == 0x08U && sub == 0x06U && proto == 0x50U);
                curIf = ifNum;
                curAlt = alt;
                curDci[0] = curDci[1] = 0U;
                curPkt[0] = curPkt[1] = 0U;
                curBurst[0] = curBurst[1] = 0U;
            }
        } else if (ty == 5U && sz >= 7U && inBot && !foundBot && (cfg[at + 3U] & 3U) == 2U) {
            const uint8_t addr = cfg[at + 2U];
            const uint32_t epNum = addr & 0xfU;
            const uint32_t dir = addr >> 7;
            const uint32_t maxPkt = (uint32_t(cfg[at + 4U]) | (uint32_t(cfg[at + 5U]) << 8)) & 0x7ffU;
            if (epNum && maxPkt && maxPkt <= 1024U) {
                curDci[dir] = epNum * 2U + dir;
                curPkt[dir] = maxPkt;
                curBurst[dir] = parseSsBurst(cfg + at + sz, totalLen - at - sz, dev.speed, maxPkt);
                if (curDci[0] && curDci[1]) {
                    foundBot = true;
                    botIf = curIf;
                    botAlt = curAlt;
                    botDci[0] = curDci[0];
                    botDci[1] = curDci[1];
                    botPkt[0] = curPkt[0];
                    botPkt[1] = curPkt[1];
                    botBurst[0] = curBurst[0];
                    botBurst[1] = curBurst[1];
                }
            }
        }
        at += sz;
    }

    if (foundBot) {
        if (controlTransfer(x, &dev, 0x00U, 9U, cfgVal, 0U, nullptr, 0U, 2000U) < 0) return false;
        const bool multiAlt = (botIf < 32U && altCnt[botIf] > 1U);
        if (botAlt != 0U || multiAlt) {
            if (controlTransfer(x, &dev, 0x01U, 11U, botAlt, botIf, nullptr, 0U, 2000U) < 0) return false;
        }
        if (!configureBulkEps(x, &dev, botDci, botPkt, botBurst)) return false;
        m->dev = dev;
        m->outDci = botDci[0];
        m->inDci = botDci[1];
        return scsiInit(m);
    }

    if (!isHub || depth >= kMaxHubDepth) return false;
    if (controlTransfer(x, &dev, 0x00U, 9U, cfgVal, 0U, nullptr, 0U, 2000U) < 0) return false;
    const uint32_t hdVal = (dev.speed >= 4U) ? 0x2a00U : 0x2900U;
    int hdLen = controlTransfer(x, &dev, 0xa0U, 6U, hdVal, 0U, m->ctrlScratchDma, 16U, 2000U);
    if (hdLen < 7 && dev.speed >= 4U) {
        hdLen = controlTransfer(x, &dev, 0xa0U, 6U, 0x2900U, 0U, m->ctrlScratchDma, 16U, 2000U);
    }
    if (hdLen < 7) return false;
    uint8_t hubDesc[16] = {};
    dmaFromDev(hubDesc, m->ctrlScratchDma, 16U);
    uint32_t numPorts = hubDesc[2] > 15U ? 15U : uint32_t(hubDesc[2]);
    if (!numPorts) return false;
    const uint32_t hubChars = uint32_t(hubDesc[3]) | (uint32_t(hubDesc[4]) << 8);
    const uint32_t ttThink = (hubChars >> 5) & 3U;
    const uint32_t pwrGoodMs = uint32_t(hubDesc[5]) * 2U;

    if (dev.speed >= 4U) (void)controlTransfer(x, &dev, 0x20U, 12U, depth, 0U, nullptr, 0U, 1000U);
    if (!configureHubSlot(x, &dev, numPorts, ttThink)) return false;

    for (uint32_t hp = 1U; hp <= numPorts; ++hp) {
        (void)controlTransfer(x, &dev, 0x23U, 3U, 8U, hp, nullptr, 0U, 1000U);
    }
    delayUs(uint64_t(pwrGoodMs > 100U ? pwrGoodMs + 20U : 120U) * 1000ULL);

    for (unsigned waitIter = 0; waitIter < 8U; ++waitIter) {
        bool any = false;
        for (uint32_t hp = 1U; hp <= numPorts; ++hp) {
            if (controlTransfer(x, &dev, 0xa3U, 0U, 0U, hp, m->ctrlScratchDma, 4U, 1000U) == 4) {
                uint8_t ps[4] = {};
                dmaFromDev(ps, m->ctrlScratchDma, 4U);
                if ((ps[0] & 1U) != 0U) {
                    any = true;
                    break;
                }
            }
        }
        if (any) break;
        delayUs(50000ULL);
    }

    for (uint32_t hp = 1U; hp <= numPorts; ++hp) {
        if (controlTransfer(x, &dev, 0xa3U, 0U, 0U, hp, m->ctrlScratchDma, 4U, 1000U) != 4) continue;
        uint8_t ps[4] = {};
        dmaFromDev(ps, m->ctrlScratchDma, 4U);
        uint32_t portSts = uint32_t(ps[0]) | (uint32_t(ps[1]) << 8);
        if ((portSts & 0x0001U) == 0U) continue;
        const bool ssReady = (dev.speed >= 4U) && ((portSts & 0x0003U) == 0x0003U) && (((portSts >> 5) & 0xfU) == 0U);
        if (!ssReady) {
            (void)controlTransfer(x, &dev, 0x23U, 1U, 16U, hp, nullptr, 0U, 1000U);
            if (controlTransfer(x, &dev, 0x23U, 3U, 4U, hp, nullptr, 0U, 1000U) < 0) continue;
            bool resetDone = false;
            const uint64_t rstEnd = nowUs() + 1200000ULL;
            while (nowUs() < rstEnd) {
                delayUs(10000ULL);
                if (controlTransfer(x, &dev, 0xa3U, 0U, 0U, hp, m->ctrlScratchDma, 4U, 1000U) != 4) break;
                dmaFromDev(ps, m->ctrlScratchDma, 4U);
                portSts = uint32_t(ps[0]) | (uint32_t(ps[1]) << 8);
                const uint32_t portChg = uint32_t(ps[2]) | (uint32_t(ps[3]) << 8);
                if ((portSts & (1U << 4)) == 0U &&
                    (((portChg & (1U << 4)) != 0U) || ((portSts & 0x0003U) == 0x0003U))) {
                    resetDone = (portSts & 0x0003U) == 0x0003U;
                    break;
                }
            }
            (void)controlTransfer(x, &dev, 0x23U, 1U, 20U, hp, nullptr, 0U, 1000U);
            if (dev.speed >= 4U) (void)controlTransfer(x, &dev, 0x23U, 1U, 29U, hp, nullptr, 0U, 1000U);
            if (!resetDone) continue;
            delayUs(30000ULL);
        }
        uint32_t childSpeed = (dev.speed >= 4U) ? dev.speed
                            : ((portSts & (1U << 9)) ? 2U : ((portSts & (1U << 10)) ? 3U : 1U));
        const uint32_t childRoute = dev.routeString | ((hp > 15U ? 15U : hp) << (4U * depth));
        uint32_t childTtSlot = 0U, childTtPort = 0U;
        if (childSpeed < 3U) {
            childTtSlot = (dev.speed == 3U) ? dev.slot : dev.ttHubSlot;
            childTtPort = (dev.speed == 3U) ? hp : dev.ttPortNum;
        }
        const uint64_t savedUsed = x->dmaUsed;
        Device child = {};
        if (!addressDevice(x, &child, dev.rootPort, childRoute, childSpeed, childTtSlot, childTtPort)) {
            x->dmaUsed = savedUsed;
            continue;
        }
        if (attachBotOrHub(m, child, depth + 1U)) return true;
        disableSlot(x, &child);
        x->dmaUsed = savedUsed;
    }
    return false;
}

inline bool mscStart(Engine *m, uintptr_t mmio, uint8_t *dma, uint64_t dmaBus, uint64_t dmaSize,
                     uint8_t *cfgHeap, uint8_t *rmwHeap) {
    bzero(m, sizeof(*m));
    m->cfgScratchHeap = cfgHeap;
    m->rmwScratchHeap = rmwHeap;
    if (!xhciInit(&m->xhci, mmio, dma, dmaBus, dmaSize)) return false;

    m->cbwDma = xhciAlloc(&m->xhci, 64ULL, 64ULL);
    m->cswDma = xhciAlloc(&m->xhci, 64ULL, 64ULL);
    m->ctrlScratchDma = xhciAlloc(&m->xhci, 64ULL, 64ULL);
    m->dataDma = xhciAlloc(&m->xhci, kUsbMaxDataBytes, 4096ULL);
    if (!m->cbwDma || !m->cswDma || !m->ctrlScratchDma || !m->dataDma) {
        xhciStop(&m->xhci);
        return false;
    }

    Controller *x = &m->xhci;
    for (uint32_t n = 1U; n <= x->maxPorts; ++n) {
        if ((portSc(x, n) & kPortPp) == 0U) portScWrite(x, n, kPortPp);
    }
    const uint64_t connectEnd = nowUs() + 2500000ULL;
    bool anyCcs = false;
    do {
        Event ev = {};
        while (xhciPoll(x, &ev)) deferEvent(x, ev);
        for (uint32_t n = 1U; n <= x->maxPorts; ++n) {
            if ((portSc(x, n) & kPortCcs) != 0U) {
                anyCcs = true;
                break;
            }
        }
        if (anyCcs) break;
        delayUs(2000ULL);
    } while (nowUs() < connectEnd);

    if (!anyCcs) {
        xhciStop(x);
        return false;
    }

    for (unsigned pass = 0; pass < 2U; ++pass) {
        for (uint32_t port = 1U; port <= x->maxPorts; ++port) {
            const uint32_t st = portSc(x, port);
            if ((st & kPortCcs) == 0U) continue;
            const bool isSs = ((st >> 10) & 0xfU) >= 4U;
            if ((pass == 0U && !isSs) || (pass == 1U && isSs)) continue;
            if (!prepareRootPort(x, port)) continue;
            const uint32_t rootSpeed = (portSc(x, port) >> 10) & 0xfU;
            const uint64_t savedUsed = x->dmaUsed;
            Device rootDev = {};
            if (!addressDevice(x, &rootDev, port, 0U, rootSpeed, 0U, 0U)) {
                x->dmaUsed = savedUsed;
                continue;
            }
            if (attachBotOrHub(m, rootDev, 0U)) return true;
            disableSlot(x, &rootDev);
            x->dmaUsed = savedUsed;
        }
    }
    xhciStop(x);
    return false;
}

inline bool mscTransferNative(Engine *m, uint64_t nativeLba, uint32_t nativeCount, bool isRead) {
    if (!nativeCount || !m->sectorSize || nativeCount > kUsbMaxDataBytes / m->sectorSize ||
        nativeLba >= m->sectors || nativeCount > m->sectors - nativeLba) {
        return false;
    }
    const uint32_t xferBytes = nativeCount * m->sectorSize;
    const bool need16 = m->useCdb16 || (nativeLba > 0xffffffffULL) ||
                        ((nativeLba + nativeCount - 1ULL) > 0xffffffffULL);
    if (need16) {
        const uint8_t cdb16[16] = {
            static_cast<uint8_t>(isRead ? 0x88U : 0x8aU), 0U,
            static_cast<uint8_t>(nativeLba >> 56), static_cast<uint8_t>(nativeLba >> 48),
            static_cast<uint8_t>(nativeLba >> 40), static_cast<uint8_t>(nativeLba >> 32),
            static_cast<uint8_t>(nativeLba >> 24), static_cast<uint8_t>(nativeLba >> 16),
            static_cast<uint8_t>(nativeLba >> 8), static_cast<uint8_t>(nativeLba),
            static_cast<uint8_t>(nativeCount >> 24), static_cast<uint8_t>(nativeCount >> 16),
            static_cast<uint8_t>(nativeCount >> 8), static_cast<uint8_t>(nativeCount),
            0U, 0U,
        };
        return botCommand(m, cdb16, sizeof(cdb16), xferBytes, isRead, 5000U) == 0;
    }
    const uint32_t lba32 = static_cast<uint32_t>(nativeLba);
    const uint8_t cdb10[10] = {
        static_cast<uint8_t>(isRead ? 0x28U : 0x2aU), 0U,
        static_cast<uint8_t>(lba32 >> 24), static_cast<uint8_t>(lba32 >> 16),
        static_cast<uint8_t>(lba32 >> 8), static_cast<uint8_t>(lba32),
        0U, static_cast<uint8_t>(nativeCount >> 8), static_cast<uint8_t>(nativeCount), 0U,
    };
    return botCommand(m, cdb10, sizeof(cdb10), xferBytes, isRead, 5000U) == 0;
}

inline bool mscRead512(Engine *m, uint64_t lba512, uint32_t count512, void *dst) {
    if (m->sectorSize == 512U) {
        if (!mscTransferNative(m, lba512, count512, true)) return false;
        dmaFromDev(dst, m->dataDma, count512 * 512U);
        return true;
    }
    if (m->sectorSize != 4096U) return false;
    const uint64_t first4k = lba512 >> 3;
    const uint64_t end4k = (lba512 + count512 + 7ULL) >> 3;
    const uint32_t count4k = static_cast<uint32_t>(end4k - first4k);
    if (count4k * 4096U > kUsbMaxDataBytes) return false;
    if (!mscTransferNative(m, first4k, count4k, true)) return false;
    const size_t byteOff = static_cast<size_t>(lba512 & 7ULL) * 512U;
    dmaFromDev(dst, m->dataDma + byteOff, count512 * 512U);
    return true;
}

inline bool mscWrite512(Engine *m, uint64_t lba512, uint32_t count512, const void *src) {
    if (m->sectorSize == 512U) {
        dmaToDev(m->dataDma, src, count512 * 512U);
        return mscTransferNative(m, lba512, count512, false);
    }
    if (m->sectorSize != 4096U || !m->rmwScratchHeap) return false;
    const auto *in = static_cast<const uint8_t *>(src);
    uint64_t cur = lba512;
    uint32_t rem = count512;
    while (rem > 0U) {
        if ((cur & 7ULL) == 0ULL && rem >= 8U) {
            const uint32_t blocks4k = rem >> 3;
            dmaToDev(m->dataDma, in, blocks4k * 4096U);
            if (!mscTransferNative(m, cur >> 3, blocks4k, false)) return false;
            in += blocks4k * 4096U;
            cur += uint64_t(blocks4k) * 8ULL;
            rem -= blocks4k * 8U;
        } else {
            const uint64_t blk4k = cur >> 3;
            const uint32_t subOff = static_cast<uint32_t>(cur & 7ULL);
            const uint32_t chunk = (8U - subOff < rem) ? (8U - subOff) : rem;
            if (!mscTransferNative(m, blk4k, 1U, true)) return false;
            dmaFromDev(m->rmwScratchHeap, m->dataDma, 4096U);
            memcpy(m->rmwScratchHeap + subOff * 512U, in, chunk * 512U);
            dmaToDev(m->dataDma, m->rmwScratchHeap, 4096U);
            if (!mscTransferNative(m, blk4k, 1U, false)) return false;
            in += chunk * 512U;
            cur += chunk;
            rem -= chunk;
        }
    }
    return true;
}

inline bool mscSync(Engine *m) {
    const uint8_t syncCdb[10] = {0x35U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    const int rc = botCommand(m, syncCdb, sizeof(syncCdb), 0U, false, 3000U);
    if (rc == 1) {
        const uint8_t sense[6] = {0x03U, 0U, 0U, 0U, 18U, 0U};
        (void)botCommand(m, sense, sizeof(sense), 18U, true, 2000U);
        return true;
    }
    return rc == 0;
}

inline bool mapFileRun(const Engine *m, uint64_t fileRel512, uint32_t want512,
                       uint64_t *outPhys512, uint32_t *outTake512) {
    uint64_t off = fileRel512;
    for (uint32_t i = 0; i < m->fileExtentCount; ++i) {
        const FileExtent &ex = m->fileExtents[i];
        if (off < ex.count512) {
            const uint64_t avail = ex.count512 - off;
            *outPhys512 = ex.physLba512 + off;
            *outTake512 = (avail < want512) ? static_cast<uint32_t>(avail) : want512;
            return true;
        }
        off -= ex.count512;
    }
    return false;
}

inline void normalizeEspBpbSector(uint8_t *sec512) {
    if (sec512[510] == 0x55U && sec512[511] == 0xaaU &&
        memcmp(sec512 + 82U, "FAT32   ", 8U) == 0 &&
        memcmp(sec512 + 71U, "MAC27EFI", 8U) == 0) {
        wrLe32(sec512 + 67U, 0x9865fa98U);
        memcpy(sec512 + 71U, "MAC27EFI   FAT32   ", 19U);
    }
}

inline bool vgptRead512(Engine *m, uint64_t vLba, uint32_t count512, void *dst) {
    const uint64_t dataEnd = kVgptDataLba + uint64_t(GkImages::storeSectors);
    const uint64_t espEnd = m->vgptHasEsp ? (m->espVirtStart512 + m->espCount512) : 0ULL;
    auto *out = static_cast<uint8_t *>(dst);
    if (vLba >= kVgptDataLba && vLba < dataEnd && count512 <= dataEnd - vLba) {
        uint64_t rel = vLba - kVgptDataLba;
        uint32_t rem = count512;
        while (rem > 0U) {
            uint64_t phys = 0ULL;
            uint32_t take = 0U;
            if (!mapFileRun(m, rel, rem, &phys, &take) || !take) return false;
            if (!mscRead512(m, phys, take, out)) return false;
            out += uint64_t(take) * 512ULL;
            rel += take;
            rem -= take;
        }
        return true;
    }
    if (m->vgptHasEsp && vLba >= m->espVirtStart512 && vLba < espEnd && count512 <= espEnd - vLba) {
        const uint64_t phys = m->espPhysStart512 + (vLba - m->espVirtStart512);
        if (!mscRead512(m, phys, count512, out)) return false;
        if (vLba == m->espVirtStart512) normalizeEspBpbSector(out);
        return true;
    }
    for (uint32_t i = 0; i < count512; ++i, out += 512U) {
        const uint64_t cur = vLba + i;
        if (cur == 0ULL) {
            memcpy(out, m->vgptMbr, 512U);
        } else if (cur == 1ULL) {
            memcpy(out, m->vgptPriHdr, 512U);
        } else if (cur == 2ULL || cur == m->vgptTotalBlocks - 33ULL) {
            memcpy(out, m->vgptEntry0, 512U);
        } else if (cur == m->vgptTotalBlocks - 1ULL) {
            memcpy(out, m->vgptBakHdr, 512U);
        } else if (cur >= kVgptDataLba && cur < dataEnd) {
            uint64_t phys = 0ULL;
            uint32_t take = 0U;
            if (!mapFileRun(m, cur - kVgptDataLba, 1U, &phys, &take) || !take) return false;
            if (!mscRead512(m, phys, 1U, out)) return false;
        } else if (m->vgptHasEsp && cur >= m->espVirtStart512 && cur < espEnd) {
            if (!mscRead512(m, m->espPhysStart512 + (cur - m->espVirtStart512), 1U, out)) return false;
            if (cur == m->espVirtStart512) normalizeEspBpbSector(out);
        } else {
            bzero(out, 512U);
        }
    }
    return true;
}

inline bool vgptWrite512(Engine *m, uint64_t vLba, uint32_t count512, const void *src) {
    const uint64_t dataEnd = kVgptDataLba + uint64_t(GkImages::storeSectors);
    if (vLba < kVgptDataLba || vLba >= dataEnd || count512 > dataEnd - vLba) return false;
    uint64_t rel = vLba - kVgptDataLba;
    uint32_t rem = count512;
    const auto *in = static_cast<const uint8_t *>(src);
    while (rem > 0U) {
        uint64_t phys = 0ULL;
        uint32_t take = 0U;
        if (!mapFileRun(m, rel, rem, &phys, &take) || !take) return false;
        if (!mscWrite512(m, phys, take, in)) return false;
        in += uint64_t(take) * 512ULL;
        rel += take;
        rem -= take;
    }
    return true;
}

inline void initVirtualGpt(Engine *m) {
    const uint64_t dataEnd = kVgptDataLba + uint64_t(GkImages::storeSectors);
    if (m->espCount512 >= 64ULL) {
        m->vgptHasEsp = true;
        m->espVirtStart512 = (dataEnd + 7ULL) & ~7ULL;
        m->vgptTotalBlocks = m->espVirtStart512 + m->espCount512 + 64ULL;
    } else {
        m->vgptHasEsp = false;
        m->espVirtStart512 = 0ULL;
        m->vgptTotalBlocks = dataEnd + 64ULL;
    }
    bzero(m->vgptMbr, sizeof(m->vgptMbr));
    m->vgptMbr[446 + 4] = 0xeeU;
    wrLe32(m->vgptMbr + 446 + 8, 1U);
    const uint64_t mbrSpan = m->vgptTotalBlocks - 1ULL;
    wrLe32(m->vgptMbr + 446 + 12, mbrSpan > 0xffffffffULL ? 0xffffffffU : static_cast<uint32_t>(mbrSpan));
    m->vgptMbr[510] = 0x55U;
    m->vgptMbr[511] = 0xaaU;

    bzero(m->vgptEntry0, sizeof(m->vgptEntry0));
    static constexpr uint8_t kAppleApfsType[16] = {
        0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11,
        0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
    };
    memcpy(m->vgptEntry0 + 0, kAppleApfsType, 16U);
    memcpy(m->vgptEntry0 + 16, GkImages::storeGuid, 16U);
    wrLe64(m->vgptEntry0 + 32, kVgptDataLba);
    wrLe64(m->vgptEntry0 + 40, dataEnd - 1ULL);
    static constexpr char kPartName[] = "macOS";
    for (unsigned i = 0; i < sizeof(kPartName) - 1U; ++i) {
        m->vgptEntry0[56 + i * 2U] = static_cast<uint8_t>(kPartName[i]);
        m->vgptEntry0[56 + i * 2U + 1U] = 0U;
    }

    if (m->vgptHasEsp) {
        // Expose USB MAC27EFI as read-only virtual s2 (Microsoft Basic Data GUID so
        // diskarbitrationd auto-mounts /Volumes/MAC27EFI and tryLoadFwMac27Efi reads rdisk0s2).
        static constexpr uint8_t kBasicDataType[16] = {
            0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44,
            0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
        };
        uint8_t *e1 = m->vgptEntry0 + 128U;
        memcpy(e1 + 0, kBasicDataType, 16U);
        memcpy(e1 + 16, GkImages::storeGuid, 16U);
        e1[16] ^= 0xa5U;
        wrLe64(e1 + 32, m->espVirtStart512);
        wrLe64(e1 + 40, m->espVirtStart512 + m->espCount512 - 1ULL);
        static constexpr char kEspName[] = "MAC27EFI";
        for (unsigned i = 0; i < sizeof(kEspName) - 1U; ++i) {
            e1[56 + i * 2U] = static_cast<uint8_t>(kEspName[i]);
            e1[56 + i * 2U + 1U] = 0U;
        }
    }

    uint32_t crc = UINT32_MAX;
    crc = GaokunNvme::crc32Update(crc, m->vgptEntry0, 512U);
    static constexpr uint8_t kZero64[64] = {};
    for (unsigned i = 0; i < (31U * 512U) / sizeof(kZero64); ++i) {
        crc = GaokunNvme::crc32Update(crc, kZero64, sizeof(kZero64));
    }
    const uint32_t arrayCrc = ~crc;

    bzero(m->vgptPriHdr, sizeof(m->vgptPriHdr));
    memcpy(m->vgptPriHdr + 0, "EFI PART", 8U);
    wrLe32(m->vgptPriHdr + 8, 0x00010000U);
    wrLe32(m->vgptPriHdr + 12, 92U);
    wrLe64(m->vgptPriHdr + 24, 1ULL);
    wrLe64(m->vgptPriHdr + 32, m->vgptTotalBlocks - 1ULL);
    wrLe64(m->vgptPriHdr + 40, kVgptDataLba);
    wrLe64(m->vgptPriHdr + 48, m->vgptTotalBlocks - 34ULL);
    memcpy(m->vgptPriHdr + 56, GkImages::storeGuid, 16U);
    m->vgptPriHdr[56] ^= 0x5aU;
    wrLe64(m->vgptPriHdr + 72, 2ULL);
    wrLe32(m->vgptPriHdr + 80, 128U);
    wrLe32(m->vgptPriHdr + 84, 128U);
    wrLe32(m->vgptPriHdr + 88, arrayCrc);
    const uint32_t priCrc = ~GaokunNvme::crc32Update(UINT32_MAX, m->vgptPriHdr, 92U);
    wrLe32(m->vgptPriHdr + 16, priCrc);

    memcpy(m->vgptBakHdr, m->vgptPriHdr, sizeof(m->vgptBakHdr));
    wrLe32(m->vgptBakHdr + 16, 0U);
    wrLe64(m->vgptBakHdr + 24, m->vgptTotalBlocks - 1ULL);
    wrLe64(m->vgptBakHdr + 32, 1ULL);
    wrLe64(m->vgptBakHdr + 72, m->vgptTotalBlocks - 33ULL);
    const uint32_t bakCrc = ~GaokunNvme::crc32Update(UINT32_MAX, m->vgptBakHdr, 92U);
    wrLe32(m->vgptBakHdr + 16, bakCrc);

    m->vgptActive = true;
}

inline bool readExfatFatEntry(Engine *m, uint64_t fatStart512, uint64_t fatEnd512,
                              uint32_t cluster, uint64_t *cachedLba, uint32_t *outNext) {
    const uint64_t byteOff = uint64_t(cluster) * 4ULL;
    const uint64_t sec512 = fatStart512 + (byteOff >> 9);
    const uint64_t pageLba = sec512 & ~7ULL;
    if (sec512 >= fatEnd512) return false;
    if (*cachedLba != pageLba) {
        const uint64_t maxAvail = (m->sectors * uint64_t(m->sectorSize)) / 512ULL;
        if (pageLba >= maxAvail) return false;
        const uint32_t cnt = (maxAvail - pageLba >= 8ULL) ? 8U : static_cast<uint32_t>(maxAvail - pageLba);
        bzero(m->cfgScratchHeap, 4096U);
        if (!mscRead512(m, pageLba, cnt, m->cfgScratchHeap)) return false;
        *cachedLba = pageLba;
    }
    const size_t inPage = static_cast<size_t>((sec512 - pageLba) * 512ULL + (byteOff & 511ULL));
    *outNext = rdLe32(m->cfgScratchHeap + inPage);
    return true;
}

inline bool tryAttachExfatPartition(Engine *m, uint64_t partStart512, uint64_t partBlocks512) {
    if (partBlocks512 <= uint64_t(GkImages::storeSectors) + 64ULL) return false;
    uint8_t *scratch = m->cfgScratchHeap;
    if (!mscRead512(m, partStart512, 1U, scratch)) return false;
    if (memcmp(scratch + 3U, "EXFAT   ", 8U) != 0) return false;

    const uint8_t bpsShift = scratch[108];
    const uint8_t spcShift = scratch[109];
    if (bpsShift < 9U || bpsShift > 12U || spcShift > (25U - bpsShift)) return false;
    const uint64_t exfatSec512 = 1ULL << (bpsShift - 9U);
    const uint64_t clusterSec512 = exfatSec512 << spcShift;

    const uint32_t fatOff = rdLe32(scratch + 80U);
    const uint32_t fatLen = rdLe32(scratch + 84U);
    const uint32_t heapOff = rdLe32(scratch + 88U);
    const uint32_t clusterCount = rdLe32(scratch + 92U);
    const uint32_t rootCluster = rdLe32(scratch + 96U);
    if (!fatOff || !fatLen || heapOff < fatOff + fatLen || clusterCount < 2U ||
        rootCluster < 2U || rootCluster >= clusterCount + 2U) {
        return false;
    }

    const uint64_t fatStart512 = partStart512 + uint64_t(fatOff) * exfatSec512;
    const uint64_t fatEnd512 = fatStart512 + uint64_t(fatLen) * exfatSec512;
    const uint64_t heapStart512 = partStart512 + uint64_t(heapOff) * exfatSec512;
    const uint64_t partEnd512 = partStart512 + partBlocks512;
    if (heapStart512 >= partEnd512) return false;

    static constexpr char kWantLower[] = "shared.raw";
    constexpr uint32_t kWantLen = sizeof(kWantLower) - 1U;
    const uint64_t wantBytes = uint64_t(GkImages::storeSectors) * 512ULL;

    bool found = false;
    bool foundNoFat = false;
    uint32_t foundFirstCluster = 0U;

    uint8_t secRem = 0U;
    bool haveStream = false;
    bool nameBad = false;
    uint32_t namePos = 0U;
    bool curNoFat = false;
    uint32_t curFirst = 0U;
    uint64_t curValid = 0ULL;
    uint64_t curSize = 0ULL;

    uint32_t dirCluster = rootCluster;
    for (unsigned dirStep = 0; dirStep < 64U && !found; ++dirStep) {
        const uint64_t cLba = heapStart512 + uint64_t(dirCluster - 2U) * clusterSec512;
        if (cLba >= partEnd512 || clusterSec512 > partEnd512 - cLba) break;
        bool endOfDir = false;
        for (uint64_t off512 = 0; off512 < clusterSec512 && !found && !endOfDir; off512 += 8ULL) {
            const uint32_t batch = (clusterSec512 - off512 >= 8ULL) ? 8U : static_cast<uint32_t>(clusterSec512 - off512);
            if (!mscRead512(m, cLba + off512, batch, scratch)) return false;
            const uint32_t bytes = batch * 512U;
            for (uint32_t at = 0; at + 32U <= bytes; at += 32U) {
                const uint8_t *e = scratch + at;
                const uint8_t et = e[0];
                if (et == 0x00U) {
                    endOfDir = true;
                    break;
                }
                if (et == 0x85U) {
                    const uint16_t attr = rdLe16(e + 4U);
                    secRem = ((attr & 0x0010U) == 0U && e[1] >= 2U) ? e[1] : 0U;
                    haveStream = false;
                    nameBad = false;
                    namePos = 0U;
                } else if (secRem > 0U) {
                    --secRem;
                    if (et == 0xc0U && !haveStream) {
                        curNoFat = (e[1] & 0x02U) != 0U;
                        const uint8_t nlen = e[3];
                        curValid = rdLe64(e + 8U);
                        curFirst = rdLe32(e + 20U);
                        curSize = rdLe64(e + 24U);
                        if (nlen == kWantLen && curSize == wantBytes && curValid == wantBytes &&
                            curFirst >= 2U && curFirst < clusterCount + 2U) {
                            haveStream = true;
                        } else {
                            nameBad = true;
                        }
                    } else if (et == 0xc1U && haveStream && !nameBad) {
                        for (uint32_t k = 0; k < 15U && namePos < kWantLen; ++k) {
                            uint16_t ch = rdLe16(e + 2U + k * 2U);
                            if (ch >= 'A' && ch <= 'Z') ch += 32U;
                            if (ch != static_cast<uint16_t>(kWantLower[namePos])) {
                                nameBad = true;
                                break;
                            }
                            ++namePos;
                        }
                        if (!nameBad && namePos == kWantLen) {
                            found = true;
                            foundNoFat = curNoFat;
                            foundFirstCluster = curFirst;
                            break;
                        }
                    }
                }
            }
        }
        if (found || endOfDir) break;
        uint64_t cachedFat = UINT64_MAX;
        uint32_t nextDir = 0U;
        if (!readExfatFatEntry(m, fatStart512, fatEnd512, dirCluster, &cachedFat, &nextDir)) break;
        if (nextDir < 2U || nextDir >= clusterCount + 2U || nextDir >= 0xfffffff7U) break;
        dirCluster = nextDir;
    }
    if (!found) return false;

    const uint64_t want512 = uint64_t(GkImages::storeSectors);
    m->fileExtentCount = 0U;
    if (foundNoFat) {
        const uint64_t start512 = heapStart512 + uint64_t(foundFirstCluster - 2U) * clusterSec512;
        if (start512 >= partEnd512 || want512 > partEnd512 - start512) return false;
        m->fileExtents[0] = {start512, want512};
        m->fileExtentCount = 1U;
    } else {
        uint64_t got512 = 0ULL;
        uint32_t cur = foundFirstCluster;
        uint64_t cachedFat = UINT64_MAX;
        while (got512 < want512) {
            if (cur < 2U || cur >= clusterCount + 2U) return false;
            const uint64_t cLba = heapStart512 + uint64_t(cur - 2U) * clusterSec512;
            if (cLba >= partEnd512 || clusterSec512 > partEnd512 - cLba) return false;
            const uint64_t take = (want512 - got512 < clusterSec512) ? (want512 - got512) : clusterSec512;
            if (m->fileExtentCount > 0U &&
                m->fileExtents[m->fileExtentCount - 1U].physLba512 +
                    m->fileExtents[m->fileExtentCount - 1U].count512 == cLba) {
                m->fileExtents[m->fileExtentCount - 1U].count512 += take;
            } else {
                if (m->fileExtentCount >= kMaxFileExtents) return false;
                m->fileExtents[m->fileExtentCount++] = {cLba, take};
            }
            got512 += take;
            if (got512 >= want512) break;
            uint32_t nextC = 0U;
            if (!readExfatFatEntry(m, fatStart512, fatEnd512, cur, &cachedFat, &nextC)) return false;
            if (nextC >= 0xfffffff7U) return false;
            cur = nextC;
        }
    }

    initVirtualGpt(m);
    return true;
}

inline bool tryAttachExfatSharedFile(Engine *m) {
    m->vgptActive = false;
    m->vgptHasEsp = false;
    m->espPhysStart512 = 0ULL;
    m->espCount512 = 0ULL;
    m->espVirtStart512 = 0ULL;
    m->fileExtentCount = 0U;
    const uint64_t diskBlocks512 = (m->sectors * uint64_t(m->sectorSize)) / 512ULL;
    if (diskBlocks512 <= uint64_t(GkImages::storeSectors) + 64ULL) return false;

    uint8_t *scratch = m->cfgScratchHeap;
    if (!mscRead512(m, 0ULL, 1U, scratch)) return false;
    if (scratch[510] != 0x55U || scratch[511] != 0xaaU) return false;

    struct PartSpan { uint64_t start; uint64_t count; };
    PartSpan spans[16] = {};
    unsigned spanCount = 0U;
    bool hasProtectiveGpt = false;

    for (unsigned i = 0; i < 4U; ++i) {
        const uint8_t *p = scratch + 446U + i * 16U;
        const uint8_t ptype = p[4];
        const uint32_t pstart = rdLe32(p + 8U);
        const uint32_t pcount = rdLe32(p + 12U);
        if (ptype == 0xeeU) {
            hasProtectiveGpt = true;
        } else if (ptype != 0U && pstart > 0U && pcount > 0U &&
                   uint64_t(pstart) < diskBlocks512 &&
                   uint64_t(pcount) <= diskBlocks512 - uint64_t(pstart) &&
                   spanCount < 16U) {
            spans[spanCount++] = {uint64_t(pstart), uint64_t(pcount)};
        }
    }

    if (hasProtectiveGpt && mscRead512(m, 1ULL, 1U, scratch) && memcmp(scratch, "EFI PART", 8U) == 0) {
        const uint64_t tableLba = rdLe64(scratch + 72U);
        const uint32_t entryCount = rdLe32(scratch + 80U);
        const uint32_t stride = rdLe32(scratch + 84U);
        if (stride == 128U && tableLba >= 2ULL && tableLba + 4ULL < diskBlocks512) {
            const uint32_t maxCheck = entryCount < 16U ? entryCount : 16U;
            if (mscRead512(m, tableLba, 4U, scratch)) {
                for (uint32_t idx = 0; idx < maxCheck && spanCount < 16U; ++idx) {
                    const uint8_t *eb = scratch + idx * 128U;
                    if ((rdLe64(eb) | rdLe64(eb + 8U)) == 0ULL) continue;
                    const uint64_t lo = rdLe64(eb + 32U);
                    const uint64_t hi = rdLe64(eb + 40U);
                    if (lo > 0ULL && hi >= lo && hi < diskBlocks512) {
                        spans[spanCount++] = {lo, hi - lo + 1ULL};
                    }
                }
            }
        }
    }

    // Locate companion FAT32 MAC27EFI partition on the same USB drive (if present)
    // so initVirtualGpt can expose it read-only as /dev/disk0s2 for WCN6855 firmware.
    for (unsigned i = 0; i < spanCount; ++i) {
        if (spans[i].count < 64ULL) continue;
        if (!mscRead512(m, spans[i].start, 1U, scratch)) continue;
        if (scratch[510] == 0x55U && scratch[511] == 0xaaU &&
            memcmp(scratch + 82U, "FAT32   ", 8U) == 0 &&
            memcmp(scratch + 71U, "MAC27EFI", 8U) == 0) {
            m->espPhysStart512 = spans[i].start;
            m->espCount512 = spans[i].count;
            break;
        }
    }

    for (unsigned i = 0; i < spanCount; ++i) {
        if (tryAttachExfatPartition(m, spans[i].start, spans[i].count)) return true;
    }
    return false;
}

// Queue adapter matching GaokunNvme::Queue<Bus> for probeGptQueue, GkImages::read, and GaokunNvmeBlock::serve.
struct Queue {
    Engine &engine;
    GaokunNvme::Report &r;
    uint32_t *pages;

    const char *read(uint64_t lba, unsigned count = 1) {
        if (!r.sector || !count || count > 8U || lba >= r.blocks || count > r.blocks - lba)
            return "bounds";
        r.lastLba = lba;
        auto *dst = pages + 2048;
        bzero(dst, 4096U);
        const bool ok = engine.vgptActive ? vgptRead512(&engine, lba, count, dst)
                                          : mscRead512(&engine, lba, count, dst);
        if (!ok) return "usb-read-error";
        ++r.ioSeq;
        ++r.reads;
        return nullptr;
    }

    const char *batchRead(uint64_t lba, unsigned count) {
        if (!r.fast || !r.sector || !count || count > 64U || lba >= r.blocks || count > r.blocks - lba)
            return "bounds";
        r.lastLba = lba;
        const unsigned bytes = (count * 512U + 4095U) & ~4095U;
        auto *dst = pages + 5120;
        bzero(dst, bytes);
        const bool ok = engine.vgptActive ? vgptRead512(&engine, lba, count, dst)
                                          : mscRead512(&engine, lba, count, dst);
        if (!ok) return "usb-batch-read-error";
        ++r.ioSeq;
        ++r.reads;
        return nullptr;
    }

    const char *write(uint64_t lba, unsigned count, const void *src) {
        if (!src || !GaokunNvme::writeAllowed(r, lba, count) || count > (r.fast ? 16U : 8U))
            return "read-only";
        r.lastWriteLba = lba;
        const bool ok = engine.vgptActive ? vgptWrite512(&engine, lba, count, src)
                                          : mscWrite512(&engine, lba, count, src);
        if (!ok) return "usb-write-error";
        ++r.ioSeq;
        ++r.writes;
        return nullptr;
    }

    const char *flush() {
        if (!r.writeEnable) return "read-only";
        if (!mscSync(&engine)) return "usb-flush-error";
        ++r.ioSeq;
        ++r.flushes;
        return nullptr;
    }
};

}  // namespace GaokunUsbStore
