// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host ASan/UBSan tests for GaokunBtQca.h WCN6855 EDL, NVM, IBS and HIDP logic
// grounded in same-board gaokun3-dev/linux (fc0dc32e1) btqca.c and hci_qca.c.
#include "GaokunBtQca.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

struct MockUart {
    std::vector<uint8_t> txLog;
    std::vector<uint8_t> rxQueue;
    size_t rxPos = 0;
    uint32_t baud = gaokun::bt::kInitBaudRate;
    unsigned setBaudCalls = 0;
    bool failSetBaud = false;

    void pushRx(std::initializer_list<uint8_t> bytes) {
        rxQueue.insert(rxQueue.end(), bytes.begin(), bytes.end());
    }

    bool setBaud(uint32_t b) {
        ++setBaudCalls;
        if (failSetBaud) return false;
        baud = b;
        return true;
    }

    bool writeBytes(const uint8_t *data, size_t len) {
        txLog.insert(txLog.end(), data, data + len);
        return true;
    }

    bool readBytes(uint8_t *out, size_t len) {
        if (rxPos + len > rxQueue.size()) return false;
        memcpy(out, rxQueue.data() + rxPos, len);
        rxPos += len;
        return true;
    }

    size_t rxRemaining() const { return rxQueue.size() - rxPos; }
};

void pushWcn6855TlvAck(MockUart &u, uint8_t cresp = 0x00U, uint8_t rtype = 0x1EU,
                       uint16_t op = gaokun::bt::kEdlPatchCmdOpcode) {
    u.pushRx({
        gaokun::bt::kH4Event,
        gaokun::bt::kEdlCmdCompleteEvt,
        5U,
        1U,
        uint8_t(op & 0xffU),
        uint8_t(op >> 8),
        cresp,
        rtype,
    });
}

void testProbeSocVersionAndBoardId() {
    using namespace gaokun::bt;
    MockUart u;
    Wcn6855BtDriver<MockUart> drv(u);

    // WCN6855 Command Complete (0x0E) version response (18-byte body):
    // ncmd=1, op=0xFC00, cresp=0x00, rtype=0x19, pad=0x00,
    // productId=0x00000013, patchVer=0x0001, romVer=0x0201, socId=0x400c1200 (GF).
    u.pushRx({
        kH4Event, kEdlCmdCompleteEvt, 18U,
        1U, 0x00U, 0xFCU, 0x00U, kEdlPatchVerResEvt, 0x00U,
        0x13U, 0x00U, 0x00U, 0x00U,
        0x01U, 0x00U,
        0x01U, 0x02U,
        0x00U, 0x12U, 0x0CU, 0x40U,
    });

    QcaSocVersion ver{};
    assert(drv.probeSocVersion(ver) == BtStatus::Ok);
    assert(ver.productId == 0x00000013U);
    assert(ver.patchVer == 0x0001U);
    assert(ver.romVer == 0x0201U);
    assert(ver.socId == 0x400C1200U);
    assert(ver.romVersion() == 0x21U);
    assert(ver.isGlobalFoundries());
    assert(u.rxRemaining() == 0U);

    // Board ID query (EDL_GET_BID_REQ_CMD = 0x23): big-endian (data[1]<<8)|data[2].
    u.pushRx({
        kH4Event, kEdlCmdCompleteEvt, 8U,
        1U, 0x00U, 0xFCU, 0x00U, kEdlGetBidReqCmd,
        0x00U, 0x01U, 0x0CU,
    });
    uint16_t bid = 0U;
    assert(drv.readBoardId(bid) == BtStatus::Ok);
    assert(bid == 0x010CU);
    assert(u.rxRemaining() == 0U);
}

void testOperatingBaudWcn6855NoPhantomReply() {
    using namespace gaokun::bt;
    MockUart u;
    Wcn6855BtDriver<MockUart> drv(u);

    // WCN6855 does NOT emit a 0x92 byte after EDL_SET_BAUDRATE (hci_qca.c:1569).
    // With an empty RX queue, switching to 3 Mbps must succeed without blocking.
    assert(drv.setOperatingBaud(kOperBaudRate, kQcaBaud3000000) == BtStatus::Ok);
    assert(u.baud == kOperBaudRate);
    assert(u.setBaudCalls == 1U);
    const uint8_t expected[5] = {kH4Command, 0x48U, 0xFCU, 1U, kQcaBaud3000000};
    assert(u.txLog.size() == 5U && memcmp(u.txLog.data(), expected, 5U) == 0);

    // Reject out-of-range baud codes (> QCA_BAUDRATE_3200000).
    assert(drv.setOperatingBaud(4000000U, 18U) == BtStatus::InvalidArg);
    assert(u.setBaudCalls == 1U);

    // Propagate UART setBaud failure.
    u.failSetBaud = true;
    assert(drv.setOperatingBaud(kOperBaudRate, kQcaBaud3000000) == BtStatus::BaudSwitchFailed);
}

void testDownloadTlvPatchSkipEvtAndFinalAck() {
    using namespace gaokun::bt;
    MockUart u;
    Wcn6855BtDriver<MockUart> drv(u);

    // 3-segment TLV_TYPE_PATCH image (243 + 243 + 14 = 500 bytes) with
    // download_mode = QCA_SKIP_EVT_VSE_CC (3) at byte offset 14.
    std::vector<uint8_t> patch(500U, 0x5AU);
    patch[0] = 0x01U; // TLV_TYPE_PATCH
    patch[14] = uint8_t(TlvDownloadMode::SkipVseCc);

    // Only ONE Command Complete (0x0E) ACK is emitted — on the final segment!
    pushWcn6855TlvAck(u);

    uint32_t segs = 0U;
    assert(drv.downloadTlvImage(patch.data(), patch.size(), segs, TlvImageType::Patch) == BtStatus::Ok);
    assert(segs == 3U);
    assert(u.rxRemaining() == 0U);
    // Exact byte count transmitted: 3 * 6-byte headers + 500 bytes payload.
    assert(u.txLog.size() == 3U * 6U + 500U);

    // Exact multiple of 243 bytes (486 bytes = 2 full segments): final segment
    // (rem == seg) must still expect Command Complete ACK.
    MockUart uExact;
    Wcn6855BtDriver<MockUart> drvExact(uExact);
    std::vector<uint8_t> exactPatch(2U * kMaxTlvSegmentBytes, 0x33U);
    exactPatch[14] = uint8_t(TlvDownloadMode::SkipVse);
    pushWcn6855TlvAck(uExact);
    assert(drvExact.downloadTlvImage(exactPatch.data(), exactPatch.size(), segs, TlvImageType::Patch) == BtStatus::Ok);
    assert(segs == 2U && uExact.rxRemaining() == 0U);

    // NVM download (TlvImageType::Nvm) uses SkipNone: every segment is acked via 0x0E.
    MockUart uNvm;
    Wcn6855BtDriver<MockUart> drvNvm(uNvm);
    std::vector<uint8_t> nvm(kMaxTlvSegmentBytes + 10U, 0x11U);
    pushWcn6855TlvAck(uNvm);
    pushWcn6855TlvAck(uNvm);
    assert(drvNvm.downloadTlvImage(nvm.data(), nvm.size(), segs, TlvImageType::Nvm) == BtStatus::Ok);
    assert(segs == 2U && uNvm.rxRemaining() == 0U);

    // Reject legacy Rome Vendor Event (0xFF) or nonzero cresp on WCN6855.
    MockUart uBad;
    Wcn6855BtDriver<MockUart> drvBad(uBad);
    uBad.pushRx({kH4Event, kEdlVendorEventCode, 3U, 0x00U, kEdlTlvDnldResEvt, 0x00U});
    assert(drvBad.downloadTlvImage(nvm.data(), 32U, segs, TlvImageType::Nvm) == BtStatus::FirmwareRejected);

    MockUart uErr;
    Wcn6855BtDriver<MockUart> drvErr(uErr);
    pushWcn6855TlvAck(uErr, /*cresp=*/0x01U, kEdlPatchTlvReqCmd);
    assert(drvErr.downloadTlvImage(nvm.data(), 32U, segs, TlvImageType::Nvm) == BtStatus::FirmwareRejected);

    // Reject truncated patch header (< 28 B) or unknown download_mode (> 3).
    assert(drvErr.downloadTlvImage(patch.data(), 27U, segs, TlvImageType::Patch) == BtStatus::InvalidArg);
    patch[14] = 9U;
    assert(drvErr.downloadTlvImage(patch.data(), patch.size(), segs, TlvImageType::Patch) == BtStatus::InvalidArg);
}

void testPatchWcn6855NvmTags() {
    using namespace gaokun::bt;

    // Nested type-4 enclosing header -> inner type-2 table with TAG 17 (HCI) + TAG 27 (Deep Sleep).
    const size_t hciTagLen = 4U;
    const size_t sleepTagLen = 1U;
    const size_t tableLen = (kTlvNvmTagHdrBytes + hciTagLen) + (kTlvNvmTagHdrBytes + sleepTagLen);
    std::vector<uint8_t> nvm(2U * kTlvHdrBytes + tableLen, 0U);

    // Outer type-4 header
    const uint32_t outer = 4U | (uint32_t(kTlvHdrBytes + tableLen) << 8);
    memcpy(nvm.data(), &outer, 4U);
    // Inner type-2 header
    const uint32_t inner = 2U | (uint32_t(tableLen) << 8);
    memcpy(nvm.data() + 4U, &inner, 4U);

    // Tag 17 (HCI): data = {0x05, 0x00, 0x99, 0x00}
    uint8_t *t1 = nvm.data() + 8U;
    t1[0] = uint8_t(kEdlTagIdHci);
    t1[2] = uint8_t(hciTagLen);
    t1[12] = 0x05U;
    t1[13] = 0x00U;
    t1[14] = 0x99U;

    // Tag 27 (Deep Sleep): data = {0x00}
    uint8_t *t2 = t1 + kTlvNvmTagHdrBytes + hciTagLen;
    t2[0] = uint8_t(kEdlTagIdDeepSleep);
    t2[2] = uint8_t(sleepTagLen);
    t2[12] = 0x00U;

    assert(patchWcn6855NvmTags(nvm.data(), nvm.size(), kQcaBaud3000000));
    assert(t1[12] == 0x85U);                // IBS bit 7 set
    assert(t1[13] == kQcaBaud3000000);      // WCN6855 baud goes in data[1]
    assert(t1[14] == 0x99U);                // data[2] (legacy Rome offset) untouched
    assert(t2[12] == 0x01U);                // deep sleep enabled

    // Truncated inner table length must fail closed.
    assert(!patchWcn6855NvmTags(nvm.data(), nvm.size() - 1U, kQcaBaud3000000));
}

void testIbsGatingAndHidp() {
    using namespace gaokun::bt;
    MockUart u;
    Wcn6855BtDriver<MockUart> drv(u);

    // IBS is disabled by default during EDL (QCA_IBS_DISABLED): 0xFE before 0x04
    // must NOT be swallowed as IBS sleep indication.
    assert(!drv.ibsEnabled());
    u.pushRx({kIbsSleepInd, kH4Event, kEdlCmdCompleteEvt, 4U, 1U, 0x03U, 0x0CU, 0x00U});
    assert(drv.hciReset() == BtStatus::UartError);

    // Once enabled post-init, IBS wake/sleep tokens are handled transparently.
    MockUart u2;
    Wcn6855BtDriver<MockUart> drv2(u2);
    drv2.setIbsEnabled(true);
    assert(drv2.ibs().enterTxSleep() == kIbsSleepInd);
    u2.pushRx({
        kIbsWakeAck,                        // reply to TX wake ind
        kIbsWakeInd,                        // controller waking RX before event
        kH4Event, kEdlCmdCompleteEvt, 4U,
        1U, 0x03U, 0x0CU, 0x00U,
    });
    assert(drv2.hciReset() == BtStatus::Ok);
    assert(drv2.ibs().wakeIndsSent == 1U && drv2.ibs().wakeAcksRecv == 1U);
    // TX log: 0xFD (wake ind), 4-byte HCI Reset, 0xFC (wake ack for RX wake ind).
    assert(u2.txLog.size() == 6U && u2.txLog[0] == kIbsWakeInd && u2.txLog[5] == kIbsWakeAck);

    // HIDP Input report extraction.
    const uint8_t acl[] = {
        kH4AclData, 0x0BU, 0x20U, 0x07U, 0x00U, // ACL handle=0x000B, payload=7
        0x03U, 0x00U, 0x41U, 0x00U,             // L2CAP len=3, cid=0x0041
        kHidpDataInput, 0x01U, 0xAAU,           // HIDP DATA|INPUT + 2-byte report
    };
    const uint8_t *rep = nullptr;
    size_t repLen = 0U;
    assert(Wcn6855BtDriver<MockUart>::extractHidpInputReport(acl, sizeof(acl), 0x0041U, rep, repLen));
    assert(repLen == 2U && rep[0] == 0x01U && rep[1] == 0xAAU);
    assert(!Wcn6855BtDriver<MockUart>::extractHidpInputReport(acl, sizeof(acl), 0x0042U, rep, repLen));
}

} // namespace

int main() {
    testProbeSocVersionAndBoardId();
    testOperatingBaudWcn6855NoPhantomReply();
    testDownloadTlvPatchSkipEvtAndFinalAck();
    testPatchWcn6855NvmTags();
    testIbsGatingAndHidp();
    std::puts("PASS gaokun_bt_qca_host");
    return 0;
}
