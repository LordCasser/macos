// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host ASan/UBSan tests for SC8280XP Bluetooth QUP0 SE2 GENI UART2, QCA WCN6855
// EDL/IBS/HIDP driver, and GaokunPeriphBridge clock-voted UART2 survey invariants.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vector>

#include "GaokunBtQca.h"
#include "GaokunGeniUart.h"
#include "GaokunPeriphBridge.h"

namespace {

using namespace gaokun::bt;
using namespace gaokun::bt::geni_uart;

struct MockGeniUartBus {
    uint32_t fwRev = (kProtoUart << 8) | 0x01u;
    uint32_t ifDisable = 0u;
    uint32_t dmaModeEn = 1u; // starts in DMA mode, initFifo must switch to FIFO cleanly
    uint32_t status = 0u;
    uint32_t gsiEventEn = 1u;
    uint32_t dmaDebug = 0u;
    uint32_t hwParam0 = (32u << 24) | (16u << 16);
    uint32_t hwParam1 = (32u << 24) | (16u << 16);
    uint32_t seIrqEn = 0xffffffffu;
    uint32_t mIrqEn = 0u, mIrqRaw = 0u;
    uint32_t sIrqEn = 0u, sIrqRaw = 0u;
    uint32_t txPack0 = 0u, txPack1 = 0u, rxPack0 = 0u, rxPack1 = 0u;
    uint32_t txLen = 0u;
    uint32_t manualRfr = 0u;
    uint32_t rootHz = 0u;
    uint32_t mClkCfg = 0u, sClkCfg = 0u;
    std::vector<uint8_t> txLog;
    std::vector<uint8_t> rxQueue;
    size_t rxCursor = 0u;

    bool setRootClock(uint32_t targetBaud, uint32_t &outRootHz) {
        outRootHz = (targetBaud == 3000000u) ? 48000000u : 7372800u;
        rootHz = outRootHz;
        return true;
    }

    uint32_t read(uint32_t off) const {
        if (off == kFwRevRo) return fwRev;
        if (off == kIfDisableRo) return ifDisable;
        if (off == kDmaModeEn) return dmaModeEn;
        if (off == kStatus) return status;
        if (off == kSeGsiEventEn) return gsiEventEn;
        if (off == kSeDmaDebug0) return dmaDebug;
        if (off == kSeHwParam0) return hwParam0;
        if (off == kSeHwParam1) return hwParam1;
        if (off == kMIrqStatus) return mIrqRaw & mIrqEn; // Hardware masks STATUS by EN!
        if (off == kSIrqStatus) return sIrqRaw & sIrqEn;
        if (off == kTxFifoStatus) return 0u;
        if (off == kRxFifoStatus) {
            const size_t avail = rxCursor < rxQueue.size() ? (rxQueue.size() - rxCursor) : 0u;
            if (!avail) return 0u;
            const size_t wc = (avail + 3u) / 4u;
            uint32_t v = static_cast<uint32_t>(wc);
            if (avail & 3u) {
                v |= kRxFifoLast | (static_cast<uint32_t>(avail & 3u) << 28);
            }
            return v;
        }
        if (off == kRxFifo0) {
            auto *self = const_cast<MockGeniUartBus *>(this);
            uint32_t word = 0u;
            const size_t avail = self->rxCursor < self->rxQueue.size()
                                     ? (self->rxQueue.size() - self->rxCursor) : 0u;
            const size_t take = avail < 4u ? avail : 4u;
            for (size_t i = 0; i < take; ++i) {
                word |= uint32_t(self->rxQueue[self->rxCursor++]) << (i * 8u);
            }
            return word;
        }
        return 0u;
    }

    void write(uint32_t off, uint32_t val) {
        if (off == kSeIrqEn) seIrqEn = val;
        else if (off == kSeGsiEventEn) gsiEventEn = val;
        else if (off == kDmaModeEn) dmaModeEn = val;
        else if (off == kMIrqEn) mIrqEn = val;
        else if (off == kSIrqEn) sIrqEn = val;
        else if (off == kMIrqClear) mIrqRaw &= ~val;
        else if (off == kSIrqClear) sIrqRaw &= ~val;
        else if (off == kTxPack0) txPack0 = val;
        else if (off == kTxPack1) txPack1 = val;
        else if (off == kRxPack0) rxPack0 = val;
        else if (off == kRxPack1) rxPack1 = val;
        else if (off == kTxTransLen) txLen = val;
        else if (off == kManualRfr) manualRfr = val;
        else if (off == kSerMClkCfg) mClkCfg = val;
        else if (off == kSerSClkCfg) sClkCfg = val;
        else if (off == kMCmd0 && val == kCmdStartTx) {
            status |= kStatusMActive;
            txStart_ = txLog.size();
        } else if (off == kTxFifo0) {
            const size_t sentSoFar = txLog.size() - txStart_;
            const size_t rem = txLen > sentSoFar ? (txLen - sentSoFar) : 0u;
            const size_t take = rem < 4u ? rem : 4u;
            for (size_t i = 0; i < take; ++i) {
                txLog.push_back(static_cast<uint8_t>((val >> (i * 8u)) & 0xffu));
            }
            if (txLog.size() - txStart_ == txLen) {
                status &= ~kStatusMActive;
                mIrqRaw |= kMIrqCmdDone;
            }
        }
    }

    void delayUs(unsigned) {}
private:
    size_t txStart_ = 0u;
};

void testGeniUartPackingIrqAndUnalignedRx() {
    MockGeniUartBus bus{};
    GeniUart2Transport<MockGeniUartBus> uart(bus, 1000u);

    assert(uart.initFifo(115200u) == nullptr);
    assert(uart.ready());
    // SE_IRQ_EN must stay 0 (zero GIC IRQs), while M_IRQ_EN / S_IRQ_EN latch local status.
    assert(bus.seIrqEn == 0u);
    assert((bus.mIrqEn & kMIrqCmdDone) != 0u);
    assert((bus.sIrqEn & kSIrqRxBreak) != 0u);
    assert(bus.gsiEventEn == 0u && (bus.dmaModeEn & 1u) == 0u);

    // Exact Linux qcom-geni-se.c 4x8 LSB-first packing vectors.
    assert(bus.txPack0 == 0x0004380eu && bus.txPack1 == 0x000c3e0eu);
    assert(bus.rxPack0 == 0x0004380eu && bus.rxPack1 == 0x000c3e0eu);
    // 7,372,800 / (115200 * 16) = 4.
    assert(uart.clkDiv() == 4u && uart.baud() == 115200u);

    // Write succeeds using masked M_IRQ_STATUS (fails if M_IRQ_EN was left 0!).
    const uint8_t msg[7] = {1, 2, 3, 4, 5, 6, 7};
    assert(uart.writeBytes(msg, sizeof(msg)));
    assert(bus.txLog.size() == sizeof(msg) && memcmp(bus.txLog.data(), msg, sizeof(msg)) == 0);

    // Regression test for rxBuf_ staging cursor leak: 100 consecutive 1-byte reads
    // across 25 4-byte FIFO words must return every byte intact with zero drops.
    for (unsigned i = 0; i < 100u; ++i) bus.rxQueue.push_back(static_cast<uint8_t>((i * 29u + 7u) & 0xffu));
    for (unsigned i = 0; i < 100u; ++i) {
        uint8_t b = 0u;
        assert(uart.readBytes(&b, 1u));
        assert(b == static_cast<uint8_t>((i * 29u + 7u) & 0xffu));
    }

    // Baud switch to 3 Mbps (48 MHz / (3M * 16) = 1) restores auto-RFR.
    assert(uart.setBaud(3000000u));
    assert(uart.baud() == 3000000u && uart.clkDiv() == 1u && bus.manualRfr == kRfrAuto);
}

void testWcn6855DriverAndIbs() {
    MockGeniUartBus bus{};
    GeniUart2Transport<MockGeniUartBus> uart(bus, 1000u);
    assert(uart.initFifo(115200u) == nullptr);
    Wcn6855BtDriver<GeniUart2Transport<MockGeniUartBus>> drv(uart);

    // 1. probeSocVersion with interleaved IBS wake indication before H4 event.
    bus.rxQueue.push_back(kIbsWakeInd);
    const uint8_t verEvt[3 + 18] = {
        kH4Event, kEdlCmdCompleteEvt, 18u,
        1u, uint8_t(kEdlPatchCmdOpcode & 0xffu), uint8_t(kEdlPatchCmdOpcode >> 8),
        0u, kEdlPatchVerResEvt, 0u,
        0x11, 0x22, 0x33, 0x44, // productId
        0x02, 0x01,             // patchVer
        0x01, 0x02,             // romVer = 0x0201
        0x05, 0x68, 0x00, 0x00, // socId
    };
    bus.rxQueue.insert(bus.rxQueue.end(), verEvt, verEvt + sizeof(verEvt));

    QcaSocVersion ver{};
    assert(drv.probeSocVersion(ver) == BtStatus::Ok);
    assert(ver.productId == 0x44332211u && ver.romVer == 0x0201u && ver.socId == 0x00006805u);
    // IBS WAKE_IND must have triggered a WAKE_ACK byte on TX.
    assert(!bus.txLog.empty() && bus.txLog.back() == kIbsWakeAck);

    // 2. Multi-segment TLV download (500 bytes -> 3 segments: 243 + 243 + 14).
    const uint8_t tlvRsp[5] = {kH4Event, kEdlVendorEventCode, 2u, kEdlTlvDnldResEvt, 0u};
    for (int i = 0; i < 3; ++i) bus.rxQueue.insert(bus.rxQueue.end(), tlvRsp, tlvRsp + sizeof(tlvRsp));
    uint8_t img[500]{};
    uint32_t segs = 0u;
    assert(drv.downloadTlvImage(img, sizeof(img), segs) == BtStatus::Ok);
    assert(segs == 3u);

    // 3. HCI Reset.
    const uint8_t rstEvt[7] = {
        kH4Event, kEdlCmdCompleteEvt, 4u, 1u,
        uint8_t(kHciOpReset & 0xffu), uint8_t(kHciOpReset >> 8), 0u,
    };
    bus.rxQueue.insert(bus.rxQueue.end(), rstEvt, rstEvt + sizeof(rstEvt));
    assert(drv.hciReset() == BtStatus::Ok);

    // 4. HIDP input report demux.
    const uint8_t acl[] = {
        kH4AclData, 0x01, 0x20, 0x09, 0x00,
        0x05, 0x00, 0x41, 0x00, // L2CAP len=5, cid=0x0041
        kHidpDataInput, 0xde, 0xad, 0xbe, 0xef,
    };
    const uint8_t *rep = nullptr;
    size_t repLen = 0u;
    assert(Wcn6855BtDriver<GeniUart2Transport<MockGeniUartBus>>::extractHidpInputReport(
        acl, sizeof(acl), 0x0041u, rep, repLen));
    assert(repLen == 4u && rep[0] == 0xde && rep[3] == 0xef);
}

void testPeriphBridgeVoteAndSafety() {
    namespace PB = GkPeriphBridge;
    PB::BridgePolicy pol{};
    pol.btMode = PB::BringupMode::ReadOnlySurvey;
    pol.usbcMode = PB::BringupMode::ReadOnlySurvey;
    pol.allowBtReset = false;

    // Paused USB MP aperture must ALWAYS be blocked.
    assert(!PB::isAllowedUsbBase(PB::kUsbMpPausedBase, pol));
    assert(PB::isAllowedUsbBase(PB::kUsbC0XhciBase, pol));
    assert(PB::isAllowedUsbBase(PB::kUsbC1XhciBase, pol));

    // Clock-voted UART2 survey: SE2 (bit 12) + shared AHB/core initially halted,
    // concurrent Wi-Fi vote (bit 20) already set. RMW restore clears ONLY bit 12!
    struct VoteBus {
        uint32_t word = (1u << 20);
        uint32_t read(uint32_t off) const { return off == PB::kGccAppsVoteOff ? word : 0xffffffffu; }
        void write(uint32_t off, uint32_t v) { if (off == PB::kGccAppsVoteOff) word = v; }
        void delayUs(unsigned) {}
    } vb{};

    auto readGcc = [&](uint64_t, uint32_t off) -> uint32_t {
        for (unsigned i = 0; i < PB::kUart2ClockCount; ++i) {
            if (off == PB::kUart2ClockCbcr[i]) {
                // Report CLK_OFF=0 once voted; HWCG branches keep HW_CTL set.
                const bool voted = (vb.word & PB::kUart2VoteBits[i]) != 0u;
                return voted ? (PB::kUart2HwcgMask & (1u << i) ? PB::kCbcrHwCtl : 0u)
                             : PB::kCbcrClkOff;
            }
        }
        return 0u;
    };
    auto readUart = [](uint64_t, uint32_t off) -> uint32_t {
        if (off == PB::kGeniFwRevRo) return (2u << 8) | 0x01u;
        return 0u;
    };

    PB::BtVoteSurvey vs{};
    const auto r = PB::surveyBtUart2WithClockVote(readGcc, vb, readUart, pol, vs);
    assert(r.valid && !r.resetTouched && vs.voteConfirmed && vs.restored);
    assert(vs.haltBefore == 0x1fu && vs.haltAfter == 0u);
    // Bit 12 (SE2-exclusive) cleared; bit 20 (Wi-Fi) and shared QUP0 bits preserved!
    assert((vb.word & (1u << 12)) == 0u);
    assert((vb.word & (1u << 20)) != 0u);
    assert((vb.word & (1u << 6)) != 0u && (vb.word & (1u << 8)) != 0u);
}

} // namespace

int main() {
    testGeniUartPackingIrqAndUnalignedRx();
    testWcn6855DriverAndIbs();
    testPeriphBridgeVoteAndSafety();
    puts("PASS gaokun_bt_uart_host (GENI UART2 packing/IRQ/rxBuf, WCN6855 EDL/IBS/HIDP, clock-vote RMW)");
    return 0;
}
