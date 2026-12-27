// SPDX-License-Identifier: BSD-2-Clause-Patent
// GaokunBtQca.h: SC8280XP WCN6855 Bluetooth QUPv3 GENI UART2 + QCA EDL +
// HCI H4 / IBS (In-Band Sleep) + HIDP keyboard/mouse demux core.
//
// Grounded in same-board gaokun3-linux:
//   - sc8280xp.dtsi: uart2: serial@988000 (size 0x4000, GIC SPI 603 -> INTID 635)
//   - sc8280xp-huawei-gaokun3.dts: wcn6855-pmu bt-enable-gpios = <&tlmm 133>,
//     wlan-enable-gpios = <&tlmm 134>, swctrl-gpios = <&tlmm 132>
//   - drivers/bluetooth/btqca.h + hci_qca.c:
//     EDL_PATCH_CMD_OPCODE=0xFC00, EDL_PATCH_VER_REQ_CMD=0x19,
//     EDL_PATCH_TLV_REQ_CMD=0x1E, MAX_SIZE_PER_TLV_SEGMENT=243,
//     HCI_IBS_SLEEP_IND=0xFE, HCI_IBS_WAKE_IND=0xFD, HCI_IBS_WAKE_ACK=0xFC.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace gaokun::bt {

// ---------------------------------------------------------------------------
// Verified SC8280XP Gaokun3 Bluetooth Hardware Constants
// ---------------------------------------------------------------------------
constexpr uint32_t kBtUart2Base      = 0x00988000U;
constexpr uint32_t kBtUart2Size      = 0x00004000U;
constexpr uint32_t kBtUart2GicIntId  = 603U + 32U; // 635
constexpr uint32_t kBtEnableGpio     = 133U;       // TLMM GPIO 133 (active high)
constexpr uint32_t kWlanEnableGpio   = 134U;       // TLMM GPIO 134 (do not toggle from BT!)
constexpr uint32_t kSwCtrlGpio       = 132U;       // TLMM GPIO 132

constexpr uint32_t kInitBaudRate     = 115200U;
constexpr uint32_t kOperBaudRate     = 3000000U;
constexpr uint8_t  kQcaBaud115200    = 0U;
constexpr uint8_t  kQcaBaud3000000   = 14U;
constexpr uint8_t  kQcaBaud3200000   = 17U;

// HCI H4 Packet Indicators
constexpr uint8_t kH4Command         = 0x01U;
constexpr uint8_t kH4AclData         = 0x02U;
constexpr uint8_t kH4ScoData         = 0x03U;
constexpr uint8_t kH4Event           = 0x04U;

// Qualcomm HCI In-Band Sleep (IBS) single-byte control tokens
constexpr uint8_t kIbsWakeAck        = 0xFCU;
constexpr uint8_t kIbsWakeInd        = 0xFDU;
constexpr uint8_t kIbsSleepInd       = 0xFEU;

// Standard & QCA Vendor HCI Opcodes
constexpr uint16_t kHciOpReset          = 0x0C03U;
constexpr uint16_t kHciOpReadBdAddr     = 0x1009U;
constexpr uint16_t kEdlPatchCmdOpcode   = 0xFC00U;
constexpr uint16_t kEdlSetBaudOpcode    = 0xFC48U;

// QCA EDL Subcommands & Events (gaokun3-linux fc0dc32e1 btqca.h)
constexpr uint8_t kEdlPatchVerReqCmd    = 0x19U;
constexpr uint8_t kEdlPatchTlvReqCmd    = 0x1EU;
constexpr uint8_t kEdlGetBuildInfoCmd   = 0x20U;
constexpr uint8_t kEdlGetBidReqCmd      = 0x23U;
constexpr uint8_t kEdlVendorEventCode   = 0xFFU;
constexpr uint8_t kEdlCmdCompleteEvt    = 0x0EU;
constexpr uint8_t kEdlCmdReqResEvt      = 0x00U;
constexpr uint8_t kEdlPatchVerResEvt    = 0x19U;
constexpr uint8_t kEdlTlvDnldResEvt     = 0x04U;
constexpr uint8_t kEdlSetBaudRspEvt     = 0x92U;

constexpr uint16_t kEdlTagIdBdAddr      = 2U;
constexpr uint16_t kEdlTagIdHci         = 17U;
constexpr uint16_t kEdlTagIdDeepSleep   = 27U;

constexpr size_t  kMaxTlvSegmentBytes   = 243U;
constexpr size_t  kTlvHdrBytes          = 4U;
constexpr size_t  kTlvPatchHdrBytes     = 24U;
constexpr size_t  kTlvNvmTagHdrBytes    = 12U;

enum class TlvDownloadMode : uint8_t {
    SkipNone  = 0U,
    SkipVse   = 1U,
    SkipCc    = 2U,
    SkipVseCc = 3U,
};

enum class TlvImageType : uint8_t {
    Patch = 1U,
    Nvm   = 2U,
};

// Patch WCN6855 NVM tags in place per gaokun3-linux btqca.c:qca_tlv_check_data().
// Enables IBS (EDL_TAG_ID_HCI data[0] |= 0x80), sets operating UART baud code
// at data[1] (soc_type >= QCA_WCN3991), and enables deep sleep (tag 27).
inline bool patchWcn6855NvmTags(uint8_t *image, size_t imageBytes, uint8_t qcaBaudCode) {
    if (!image || imageBytes < kTlvHdrBytes || qcaBaudCode > kQcaBaud3200000) return false;
    auto le16 = [](const uint8_t *p) -> uint16_t {
        return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
    };
    auto le32 = [](const uint8_t *p) -> uint32_t {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
               (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    };

    size_t hdrOff = 0U;
    uint32_t typeLen = le32(image + hdrOff);
    uint8_t type = uint8_t(typeLen & 0xffU);
    uint32_t length = typeLen >> 8;

    // Multi-set NVM containers wrap the first tag table inside a type-4 header.
    if (type == 4U) {
        if (imageBytes < 2U * kTlvHdrBytes) return false;
        hdrOff += kTlvHdrBytes;
        typeLen = le32(image + hdrOff);
        type = uint8_t(typeLen & 0xffU);
        length = typeLen >> 8;
    }

    if (type != 2U) return true;
    const size_t dataOff = hdrOff + kTlvHdrBytes;
    if (length > imageBytes - dataOff) return false;

    uint8_t *data = image + dataOff;
    size_t idx = 0U;
    while (idx + kTlvNvmTagHdrBytes <= length) {
        const uint16_t tagId = le16(data + idx);
        const uint16_t tagLen = le16(data + idx + 2U);
        if (tagLen > length - idx - kTlvNvmTagHdrBytes) return false;
        uint8_t *tagData = data + idx + kTlvNvmTagHdrBytes;
        if (tagId == kEdlTagIdBdAddr) {
            if (tagLen != 6U) return false;
        } else if (tagId == kEdlTagIdHci) {
            if (tagLen < 3U) return false;
            tagData[0] |= 0x80U;        // enable controller IBS
            tagData[1] = qcaBaudCode;   // WCN6855 (>= WCN3991) UART baud index
        } else if (tagId == kEdlTagIdDeepSleep) {
            if (tagLen < 1U) return false;
            tagData[0] |= 0x01U;        // enable deep sleep
        }
        idx += kTlvNvmTagHdrBytes + tagLen;
    }
    return true;
}

// Bluetooth HIDP (HID Profile over L2CAP) constants for keyboard/mouse coexistence
constexpr uint16_t kHidpPsmControl      = 0x0011U;
constexpr uint16_t kHidpPsmInterrupt    = 0x0013U;
constexpr uint8_t  kHidpDataInput       = 0xA1U; // DATA | INPUT

// ---------------------------------------------------------------------------
// QCA IBS (In-Band Sleep) State Machine
// ---------------------------------------------------------------------------
enum class IbsState : uint8_t {
    Asleep = 0,
    Waking,
    Awake,
};

struct IbsController {
    IbsState txState = IbsState::Awake;
    IbsState rxState = IbsState::Awake;
    uint32_t wakeIndsSent = 0;
    uint32_t wakeAcksRecv = 0;
    uint32_t sleepIndsRecv = 0;

    // Handle a single incoming IBS byte; returns optional reply byte (0 = none).
    uint8_t onRxByte(uint8_t b) {
        if (b == kIbsSleepInd) {
            rxState = IbsState::Asleep;
            ++sleepIndsRecv;
            return 0U;
        }
        if (b == kIbsWakeInd) {
            rxState = IbsState::Awake;
            return kIbsWakeAck;
        }
        if (b == kIbsWakeAck) {
            if (txState == IbsState::Waking) {
                txState = IbsState::Awake;
                ++wakeAcksRecv;
            }
            return 0U;
        }
        return 0U;
    }

    // Request TX wake-up if currently asleep; returns kIbsWakeInd if caller must emit it.
    uint8_t prepareTx() {
        if (txState == IbsState::Asleep) {
            txState = IbsState::Waking;
            ++wakeIndsSent;
            return kIbsWakeInd;
        }
        return 0U;
    }

    uint8_t enterTxSleep() {
        if (txState == IbsState::Awake) {
            txState = IbsState::Asleep;
            return kIbsSleepInd;
        }
        return 0U;
    }
};

// ---------------------------------------------------------------------------
// QCA WCN6855 Version Info & Boot / Firmware State Machine
// ---------------------------------------------------------------------------
struct QcaSocVersion {
    uint32_t productId = 0;
    uint16_t patchVer = 0;
    uint16_t romVer = 0;
    uint32_t socId = 0;

    // gaokun3-linux btqca.c:qca_uart_setup(): ROM version byte for hpbtfw%02x.tlv.
    uint8_t romVersion() const {
        return uint8_t(((romVer & 0x0f00U) >> 4) | (romVer & 0x000fU));
    }

    // gaokun3-linux btqca.c:qca_get_nvm_name_by_board(): GlobalFoundries variant ("g").
    bool isGlobalFoundries() const {
        return (socId & 0x0000ff00U) == 0x00001200U;
    }
};

enum class BtStatus : int {
    Ok = 0,
    InvalidArg = -1,
    UartError = -2,
    BadResponse = -3,
    BaudSwitchFailed = -4,
    FirmwareRejected = -5,
    ResetFailed = -6,
};

// UartTransport concept:
//   bool setBaud(uint32_t baud);
//   bool writeBytes(const uint8_t *data, size_t len);
//   bool readBytes(uint8_t *out, size_t len);
template <typename UartTransport>
class Wcn6855BtDriver {
public:
    explicit Wcn6855BtDriver(UartTransport &uart) : uart_(uart) {}

    BtStatus probeSocVersion(QcaSocVersion &out) {
        out = {};
        const uint8_t cmd[5] = {
            kH4Command,
            uint8_t(kEdlPatchCmdOpcode & 0xffU),
            uint8_t(kEdlPatchCmdOpcode >> 8),
            1U,
            kEdlPatchVerReqCmd,
        };
        if (!sendH4(cmd, sizeof(cmd))) return BtStatus::UartError;

        uint8_t hdr[3]{};
        if (!readH4EventHeader(hdr)) return BtStatus::UartError;
        // gaokun3-linux fc0dc32e1 btqca.c:qca_read_soc_version and
        // QcaBluetooth 2e10ce0cb32 qbt_core.c:qbt_command. WCN6855 returns
        // Command Complete, with a three-byte EDL prefix after ncmd/opcode.
        uint8_t body[3 + 3 + 12]{};
        if (hdr[1] != kEdlCmdCompleteEvt || hdr[2] != sizeof(body)) {
            return BtStatus::BadResponse;
        }
        if (!uart_.readBytes(body, sizeof(body))) return BtStatus::UartError;
        if (body[1] != cmd[1] || body[2] != cmd[2] ||
            body[3] != 0U || body[4] != kEdlPatchVerResEvt) return BtStatus::BadResponse;
        QcaSocVersion version{};
        memcpy(&version.productId, body + 6U, 4U);
        memcpy(&version.patchVer,  body + 10U, 2U);
        memcpy(&version.romVer,    body + 12U, 2U);
        memcpy(&version.socId,     body + 14U, 4U);
        if (!version.romVer || !version.socId) return BtStatus::BadResponse;
        out = version;
        return BtStatus::Ok;
    }

    // Query WCN6855 board ID (EDL_GET_BID_REQ_CMD = 0x23) for NVM selection
    // per gaokun3-linux btqca.c:qca_read_fw_board_id().
    BtStatus readBoardId(uint16_t &outBoardId) {
        outBoardId = 0U;
        const uint8_t cmd[5] = {
            kH4Command,
            uint8_t(kEdlPatchCmdOpcode & 0xffU),
            uint8_t(kEdlPatchCmdOpcode >> 8),
            1U,
            kEdlGetBidReqCmd,
        };
        if (!sendH4(cmd, sizeof(cmd))) return BtStatus::UartError;

        uint8_t hdr[3]{};
        if (!readH4EventHeader(hdr)) return BtStatus::UartError;
        if (hdr[1] != kEdlCmdCompleteEvt || hdr[2] < 8U || hdr[2] > 32U) {
            return BtStatus::BadResponse;
        }
        uint8_t body[32]{};
        if (!uart_.readBytes(body, hdr[2])) return BtStatus::UartError;
        if (body[1] != cmd[1] || body[2] != cmd[2] ||
            body[3] != kEdlCmdReqResEvt || body[4] != kEdlGetBidReqCmd) {
            return BtStatus::BadResponse;
        }
        outBoardId = uint16_t((uint16_t(body[6]) << 8) | uint16_t(body[7]));
        return BtStatus::Ok;
    }

    // Switch WCN6855 operating UART baud rate per gaokun3-linux hci_qca.c:
    // qca_set_baudrate() and qca_set_speed(). Unlike WCN3990, WCN6855 does
    // not emit a vendor baud-change event (0x92) after EDL_SET_BAUDRATE.
    BtStatus setOperatingBaud(uint32_t targetBaud, uint8_t qcaBaudCode) {
        if (qcaBaudCode > kQcaBaud3200000) return BtStatus::InvalidArg;
        const uint8_t cmd[5] = {
            kH4Command,
            uint8_t(kEdlSetBaudOpcode & 0xffU),
            uint8_t(kEdlSetBaudOpcode >> 8),
            1U,
            qcaBaudCode,
        };
        if (!sendH4(cmd, sizeof(cmd))) return BtStatus::UartError;
        if (!uart_.setBaud(targetBaud)) return BtStatus::BaudSwitchFailed;
        return BtStatus::Ok;
    }

    // Download a WCN6855 TLV firmware patch or NVM image in <= 243-byte EDL
    // segments per gaokun3-linux btqca.c:qca_tlv_check_data(),
    // qca_download_firmware(), and qca_tlv_send_segment() (soc_type >= WCN3991).
    BtStatus downloadTlvImage(const uint8_t *image, size_t imageBytes,
                              uint32_t &outSegments,
                              TlvImageType imageType = TlvImageType::Patch) {
        outSegments = 0U;
        if (!image || imageBytes == 0U) return BtStatus::InvalidArg;

        TlvDownloadMode mode = TlvDownloadMode::SkipNone;
        if (imageType == TlvImageType::Patch) {
            if (imageBytes < kTlvHdrBytes + kTlvPatchHdrBytes) return BtStatus::InvalidArg;
            const uint8_t rawMode = image[kTlvHdrBytes + 10U];
            if (rawMode > uint8_t(TlvDownloadMode::SkipVseCc)) return BtStatus::InvalidArg;
            mode = static_cast<TlvDownloadMode>(rawMode);
        }

        size_t offset = 0U;
        uint8_t pkt[4U + 2U + kMaxTlvSegmentBytes]{};
        while (offset < imageBytes) {
            const size_t rem = imageBytes - offset;
            const size_t seg = rem > kMaxTlvSegmentBytes ? kMaxTlvSegmentBytes : rem;
            pkt[0] = kH4Command;
            pkt[1] = uint8_t(kEdlPatchCmdOpcode & 0xffU);
            pkt[2] = uint8_t(kEdlPatchCmdOpcode >> 8);
            pkt[3] = uint8_t(seg + 2U);
            pkt[4] = kEdlPatchTlvReqCmd;
            pkt[5] = uint8_t(seg);
            memcpy(pkt + 6U, image + offset, seg);

            if (!sendH4(pkt, 6U + seg)) return BtStatus::UartError;

            // Final segment is always acknowledged regardless of download_mode.
            const bool isLast = (rem == seg) || (seg < kMaxTlvSegmentBytes);
            const bool skipEvt = !isLast &&
                (mode == TlvDownloadMode::SkipVse || mode == TlvDownloadMode::SkipVseCc);
            if (!skipEvt) {
                // WCN6855 (>= WCN3991) sends Command Complete (0x0E) with
                // ncmd + opcode(0xFC00) + edl_event_hdr{cresp=0x00, rtype=0x1E}.
                uint8_t hdr[3]{};
                if (!readH4EventHeader(hdr)) return BtStatus::UartError;
                if (hdr[1] != kEdlCmdCompleteEvt || hdr[2] != 5U) {
                    return BtStatus::FirmwareRejected;
                }
                uint8_t body[5]{};
                if (!uart_.readBytes(body, sizeof(body))) return BtStatus::UartError;
                if (body[1] != pkt[1] || body[2] != pkt[2] ||
                    body[3] != kEdlCmdReqResEvt || body[4] != kEdlPatchTlvReqCmd) {
                    return BtStatus::FirmwareRejected;
                }
            }
            offset += seg;
            ++outSegments;
        }
        return BtStatus::Ok;
    }

    BtStatus hciReset() {
        const uint8_t cmd[4] = {
            kH4Command,
            uint8_t(kHciOpReset & 0xffU),
            uint8_t(kHciOpReset >> 8),
            0U,
        };
        if (!sendH4(cmd, sizeof(cmd))) return BtStatus::UartError;

        uint8_t hdr[3]{};
        if (!readH4EventHeader(hdr)) return BtStatus::UartError;
        if (hdr[1] != kEdlCmdCompleteEvt || hdr[2] < 4U || hdr[2] > 32U) {
            return BtStatus::ResetFailed;
        }
        uint8_t body[32]{};
        if (!uart_.readBytes(body, hdr[2])) return BtStatus::UartError;
        const uint16_t op = uint16_t(body[1]) | (uint16_t(body[2]) << 8);
        if (op != kHciOpReset || body[3] != 0U) return BtStatus::ResetFailed;
        return BtStatus::Ok;
    }

    // Parse an incoming HCI ACL packet carrying an L2CAP HIDP Input report
    // (for Bluetooth keyboard/mouse coexistence).
    static bool extractHidpInputReport(const uint8_t *aclPkt, size_t aclLen,
                                       uint16_t expectedInterruptCid,
                                       const uint8_t *&outReport, size_t &outReportLen) {
        outReport = nullptr;
        outReportLen = 0U;
        // H4(1) + ACL hdr(4) + L2CAP hdr(4) + HIDP hdr(1) = 10 bytes minimum
        if (!aclPkt || aclLen < 10U || aclPkt[0] != kH4AclData) return false;
        const uint16_t aclPayloadLen = uint16_t(aclPkt[3]) | (uint16_t(aclPkt[4]) << 8);
        if (aclLen < 5U + aclPayloadLen || aclPayloadLen < 5U) return false;

        const uint16_t l2Len = uint16_t(aclPkt[5]) | (uint16_t(aclPkt[6]) << 8);
        const uint16_t l2Cid = uint16_t(aclPkt[7]) | (uint16_t(aclPkt[8]) << 8);
        if (l2Cid != expectedInterruptCid || l2Len < 2U || 4U + l2Len > aclPayloadLen) {
            return false;
        }
        if (aclPkt[9] != kHidpDataInput) return false;

        outReport = aclPkt + 10U;
        outReportLen = l2Len - 1U;
        return true;
    }

    // IBS must remain disabled during EDL download (hci_qca.c:QCA_IBS_DISABLED)
    // and enabled only after NVM configuration and HCI Reset succeed.
    void setIbsEnabled(bool enabled) { ibsEnabled_ = enabled; }
    bool ibsEnabled() const { return ibsEnabled_; }
    IbsController &ibs() { return ibs_; }

private:
    bool sendH4(const uint8_t *data, size_t len) {
        if (ibsEnabled_) {
            const uint8_t wake = ibs_.prepareTx();
            if (wake != 0U) {
                if (!uart_.writeBytes(&wake, 1U)) return false;
                uint8_t ack = 0U;
                if (!uart_.readBytes(&ack, 1U)) return false;
                (void)ibs_.onRxByte(ack);
                if (ibs_.txState != IbsState::Awake) return false;
            }
        }
        return uart_.writeBytes(data, len);
    }

    bool readH4EventHeader(uint8_t (&hdr)[3]) {
        // Consume any interleaved IBS control bytes only once IBS is active.
        for (unsigned guard = 0; guard < 16U; ++guard) {
            uint8_t b = 0U;
            if (!uart_.readBytes(&b, 1U)) return false;
            if (ibsEnabled_ &&
                (b == kIbsSleepInd || b == kIbsWakeInd || b == kIbsWakeAck)) {
                const uint8_t reply = ibs_.onRxByte(b);
                if (reply != 0U && !uart_.writeBytes(&reply, 1U)) return false;
                continue;
            }
            if (b != kH4Event) return false;
            hdr[0] = b;
            return uart_.readBytes(hdr + 1U, 2U);
        }
        return false;
    }

    UartTransport &uart_;
    IbsController ibs_{};
    bool ibsEnabled_ = false;
};

} // namespace gaokun::bt
