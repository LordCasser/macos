// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host ASan+UBSan unit tests for GaokunKeyStoreState.inc (gk-aks-state=1|2).
#include <assert.h>
#include <initializer_list>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Host stand-ins for XNU IOKit types/constants (exact hex values from IOKit/IOReturn.h).
using IOReturn = int32_t;
using IOByteCount = uint64_t;
using IODirection = uint32_t;

static constexpr IOReturn kIOReturnSuccess = 0;
static constexpr IOReturn kIOReturnError = static_cast<IOReturn>(0xe00002bcU);
static constexpr IOReturn kIOReturnBadArgument = static_cast<IOReturn>(0xe00002c2U);
static constexpr IOReturn kIOReturnUnsupported = static_cast<IOReturn>(0xe00002c7U);
static constexpr IOReturn kIOReturnVMError = static_cast<IOReturn>(0xe00002c8U);
static constexpr IOReturn kIOReturnNoSpace = static_cast<IOReturn>(0xe00002dbU);
static constexpr IOReturn kIOReturnNotFound = static_cast<IOReturn>(0xe00002f0U);
static constexpr IODirection kIODirectionIn = 1;

#include "GaokunKeyStoreState.inc"

namespace {

// Minimal DER state encoder mirroring NativeKeyStoreEvents.cpp::native_aks_encode_state.
struct DerWriter {
    uint8_t *p;
    size_t cap;
    size_t n = 0;
    bool ok = true;
    void put(uint8_t b) {
        if (n < cap)
            p[n++] = b;
        else
            ok = false;
    }
    void len(size_t l) {
        if (l < 0x80) {
            put(static_cast<uint8_t>(l));
        } else {
            put(0x81);
            put(static_cast<uint8_t>(l));
        }
    }
};

size_t derIntegerContent(uint64_t v, uint8_t out[9]) {
    uint8_t raw[8];
    for (int i = 0; i < 8; ++i) raw[i] = static_cast<uint8_t>(v >> (56 - 8 * i));
    size_t start = 0;
    while (start < 7 && raw[start] == 0) ++start;
    size_t n = 0;
    if (raw[start] & 0x80) out[n++] = 0;
    while (start < 8) out[n++] = raw[start++];
    return n;
}

size_t mockEncodeState(uint8_t *out, size_t cap, uint32_t lockState) {
    struct Entry {
        const char *key;
        uint64_t value;
    };
    const Entry entries[] = {
        {"ss", 4}, {"sls", lockState}, {"sb", 0},   {"sfa", 0}, {"sgs", 0},
        {"sas", 0}, {"sgpe", 0},       {"srcd", 0}, {"sms", 0}, {"bh", 0},
    };
    size_t total = 0;
    for (const Entry &e : entries) {
        uint8_t c[9];
        const size_t kl = strlen(e.key);
        total += 2 + (2 + kl) + (2 + derIntegerContent(e.value, c));
    }
    DerWriter w{out, cap};
    w.put(0x31);
    w.len(total);
    for (const Entry &e : entries) {
        uint8_t c[9];
        const size_t kl = strlen(e.key);
        const size_t il = derIntegerContent(e.value, c);
        w.put(0x30);
        w.len((2 + kl) + (2 + il));
        w.put(0x0c);
        w.put(static_cast<uint8_t>(kl));
        for (size_t i = 0; i < kl; ++i) w.put(static_cast<uint8_t>(e.key[i]));
        w.put(0x02);
        w.put(static_cast<uint8_t>(il));
        for (size_t i = 0; i < il; ++i) w.put(c[i]);
    }
    return w.ok ? w.n : 0;
}

struct MockDescriptor {
    uint8_t buf[256] = {};
    IOByteCount length = sizeof(buf);
    int wireBalance = 0;
    int prepareCalls = 0;
    int completeCalls = 0;
    int writeCalls = 0;
    IODirection lastPrepareDir = 0;
    IODirection lastCompleteDir = 0;
    IOReturn prepareRc = kIOReturnSuccess;
    IOReturn completeRc = kIOReturnSuccess;
    int64_t forceShortWrite = -1;  // if >= 0, return this byte count instead of len

    IOByteCount getLength() const { return length; }

    IOReturn prepare(IODirection dir) {
        ++prepareCalls;
        lastPrepareDir = dir;
        if (prepareRc == kIOReturnSuccess) ++wireBalance;
        return prepareRc;
    }

    IOByteCount writeBytes(IOByteCount offset, const void *bytes, IOByteCount len) {
        ++writeCalls;
        // Must only be called while prepared/wired (the exact XNU IOGMD invariant).
        assert(wireBalance > 0);
        assert(offset + len <= sizeof(buf));
        const IOByteCount actual =
            (forceShortWrite >= 0 && static_cast<IOByteCount>(forceShortWrite) < len)
                ? static_cast<IOByteCount>(forceShortWrite)
                : len;
        if (actual > 0) memcpy(buf + offset, bytes, actual);
        return actual;
    }

    IOReturn complete(IODirection dir) {
        ++completeCalls;
        lastCompleteDir = dir;
        assert(wireBalance > 0);
        --wireBalance;
        return completeRc;
    }
};

struct MockArgs {
    const uint64_t *scalarInput = nullptr;
    uint32_t scalarInputCount = 0;
    const void *structureInput = nullptr;
    uint32_t structureInputSize = 0;
    MockDescriptor *structureInputDescriptor = nullptr;
    uint64_t *scalarOutput = nullptr;
    uint32_t scalarOutputCount = 0;
    void *structureOutput = nullptr;
    uint32_t structureOutputSize = 0;
    MockDescriptor *structureOutputDescriptor = nullptr;
    uint32_t structureOutputDescriptorSize = 0;
};

// Minimal DER SET{SEQUENCE{UTF8String, INTEGER}} lookup to verify encoded payloads.
bool derLookupInt(const uint8_t *buf, size_t n, const char *wantKey, uint64_t &valOut) {
    if (n < 2 || buf[0] != 0x31) return false;
    size_t pos = 1;
    size_t setLen = buf[pos++];
    if (setLen == 0x81) {
        if (pos >= n) return false;
        setLen = buf[pos++];
    } else if (setLen & 0x80) {
        return false;
    }
    if (pos + setLen != n) return false;
    const size_t wantLen = strlen(wantKey);
    while (pos < n) {
        if (pos + 2 > n || buf[pos++] != 0x30) return false;
        size_t seqLen = buf[pos++];
        if (pos + seqLen > n) return false;
        const size_t seqEnd = pos + seqLen;
        if (pos + 2 > seqEnd || buf[pos++] != 0x0c) return false;
        const size_t kl = buf[pos++];
        if (pos + kl > seqEnd) return false;
        const uint8_t *kp = buf + pos;
        pos += kl;
        if (pos + 2 > seqEnd || buf[pos++] != 0x02) return false;
        const size_t il = buf[pos++];
        if (il == 0 || il > 9 || pos + il != seqEnd) return false;
        uint64_t v = 0;
        for (size_t i = 0; i < il; ++i) v = (v << 8) | buf[pos + i];
        pos = seqEnd;
        if (kl == wantLen && memcmp(kp, wantKey, wantLen) == 0) {
            valOut = v;
            return true;
        }
    }
    return false;
}

void testBootArgParsing() {
    using namespace gaokun::aks_state;
    assert(parseReadOnlyModeArg(false, 1) == 0u);
    assert(parseReadOnlyModeArg(true, 0) == 0u);
    assert(parseReadOnlyModeArg(true, 1) == 1u);
    assert(parseReadOnlyModeArg(true, 2) == 2u);
    assert(parseReadOnlyModeArg(true, 3) == 0u);
    assert(parseReadOnlyModeArg(true, 0xffffffffu) == 0u);
    assert(lockStateForMode(1u) == 3u);
    assert(lockStateForMode(2u) == 0u);
}

void testHandleAllowlist() {
    using namespace gaokun::aks_state;
    // Allowed handles: 0, -2, -3, -6 (both sign-extended and zero-extended).
    const uint64_t allowed[] = {
        0ULL,
        static_cast<uint64_t>(static_cast<int64_t>(-2)),
        static_cast<uint64_t>(static_cast<uint32_t>(-2)),
        static_cast<uint64_t>(static_cast<int64_t>(-3)),
        static_cast<uint64_t>(static_cast<uint32_t>(-3)),
        static_cast<uint64_t>(static_cast<int64_t>(-6)),
        static_cast<uint64_t>(static_cast<uint32_t>(-6)),
    };
    for (uint64_t h : allowed) assert(isAllowedStateHandle(h));

    // Rejected handles: -1 (bad_keybag_handle), per-user -uid (-501, -4, -5, -7),
    // positive handles, and corrupt upper-32-bit spoofs of 0 / -3.
    const uint64_t rejected[] = {
        static_cast<uint64_t>(static_cast<int64_t>(-1)),
        static_cast<uint64_t>(static_cast<uint32_t>(-1)),
        static_cast<uint64_t>(static_cast<int64_t>(-4)),
        static_cast<uint64_t>(static_cast<int64_t>(-5)),
        static_cast<uint64_t>(static_cast<int64_t>(-7)),
        static_cast<uint64_t>(static_cast<int64_t>(-501)),
        static_cast<uint64_t>(static_cast<uint32_t>(-501)),
        1ULL,
        501ULL,
        0x0000000100000000ULL,  // upper bits set, low32 == 0
        0xffffffff00000000ULL,  // invalid sign-extension of 0
        0x00000001fffffffdULL,  // upper bits set, low32 == -3
        0x12345678fffffffeULL,  // upper bits set, low32 == -2
    };
    for (uint64_t h : rejected) assert(!isAllowedStateHandle(h));
}

void testWriteOutputBalanced() {
    using namespace gaokun::aks_state;
    const uint8_t payload[5] = {1, 2, 3, 4, 5};

    // 1. Happy-path OOL descriptor: balanced prepare/complete with kIODirectionIn.
    {
        MockDescriptor desc;
        MockArgs args;
        args.structureOutputDescriptor = &desc;
        args.structureOutputDescriptorSize = 0xdeadbeefU;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnSuccess);
        assert(desc.prepareCalls == 1);
        assert(desc.completeCalls == 1);
        assert(desc.writeCalls == 1);
        assert(desc.wireBalance == 0);
        assert(desc.lastPrepareDir == kIODirectionIn);
        assert(desc.lastCompleteDir == kIODirectionIn);
        assert(args.structureOutputDescriptorSize == sizeof(payload));
        assert(memcmp(desc.buf, payload, sizeof(payload)) == 0);
    }

    // 2. OOL buffer too small: fails before prepare().
    {
        MockDescriptor desc;
        desc.length = 4;
        MockArgs args;
        args.structureOutputDescriptor = &desc;
        args.structureOutputDescriptorSize = 77;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnNoSpace);
        assert(desc.prepareCalls == 0);
        assert(desc.completeCalls == 0);
        assert(desc.writeCalls == 0);
        assert(desc.wireBalance == 0);
        assert(args.structureOutputDescriptorSize == 77);
    }

    // 3. prepare() failure: does not write or call complete().
    {
        MockDescriptor desc;
        desc.prepareRc = kIOReturnVMError;
        MockArgs args;
        args.structureOutputDescriptor = &desc;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnVMError);
        assert(desc.prepareCalls == 1);
        assert(desc.writeCalls == 0);
        assert(desc.completeCalls == 0);
        assert(desc.wireBalance == 0);
    }

    // 4. Short writeBytes(): still calls complete(), returns kIOReturnNoSpace, size untouched.
    {
        MockDescriptor desc;
        desc.forceShortWrite = 3;
        MockArgs args;
        args.structureOutputDescriptor = &desc;
        args.structureOutputDescriptorSize = 99;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnNoSpace);
        assert(desc.prepareCalls == 1);
        assert(desc.writeCalls == 1);
        assert(desc.completeCalls == 1);
        assert(desc.wireBalance == 0);
        assert(args.structureOutputDescriptorSize == 99);
    }

    // 5. complete() error: propagates error, wireBalance == 0, size untouched.
    {
        MockDescriptor desc;
        desc.completeRc = kIOReturnError;
        MockArgs args;
        args.structureOutputDescriptor = &desc;
        args.structureOutputDescriptorSize = 55;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnError);
        assert(desc.prepareCalls == 1);
        assert(desc.writeCalls == 1);
        assert(desc.completeCalls == 1);
        assert(desc.wireBalance == 0);
        assert(args.structureOutputDescriptorSize == 55);
    }

    // 6. Inline structureOutput happy path + too small + null args.
    {
        uint8_t out[8] = {};
        MockArgs args;
        args.structureOutput = out;
        args.structureOutputSize = sizeof(out);
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnSuccess);
        assert(args.structureOutputSize == sizeof(payload));
        assert(memcmp(out, payload, sizeof(payload)) == 0);

        args.structureOutputSize = 2;
        assert(writeOutputBalanced(&args, payload, sizeof(payload)) == kIOReturnNoSpace);
        assert(writeOutputBalanced(static_cast<MockArgs *>(nullptr), payload, sizeof(payload)) ==
               kIOReturnBadArgument);
    }
}

void testStrict5SelectorDispatch() {
    using namespace gaokun::aks_state;

    // Null args always returns kIOReturnError.
    assert(dispatchReadOnlyMethod(0, static_cast<MockArgs *>(nullptr), 3, mockEncodeState) ==
           kIOReturnError);

    // Exhaustive check across selectors 0..255: ONLY {0, 7, 17, 31, 35} are handled;
    // every other selector MUST return kIOReturnUnsupported without touching outputs.
    for (uint32_t sel = 0; sel < 256; ++sel) {
        if (sel == 0 || sel == 7 || sel == 17 || sel == 31 || sel == 35) continue;
        uint64_t in[2] = {0, 1};
        uint64_t outScalar[2] = {0xaaaaULL, 0xbbbbULL};
        uint8_t outStruct[64];
        memset(outStruct, 0x5a, sizeof(outStruct));
        MockArgs args;
        args.scalarInput = in;
        args.scalarInputCount = 2;
        args.scalarOutput = outScalar;
        args.scalarOutputCount = 2;
        args.structureOutput = outStruct;
        args.structureOutputSize = sizeof(outStruct);
        const IOReturn rc = dispatchReadOnlyMethod(sel, &args, 3, mockEncodeState);
        assert(rc == kIOReturnUnsupported);
        assert(outScalar[0] == 0xaaaaULL && outScalar[1] == 0xbbbbULL);
        assert(args.scalarOutputCount == 2);
        assert(args.structureOutputSize == sizeof(outStruct));
        for (uint8_t b : outStruct) assert(b == 0x5a);
    }

    // Selector 0: open handshake (zero inputs -> kIOReturnSuccess, rejects unexpected inputs).
    {
        MockArgs args;
        assert(dispatchReadOnlyMethod(0, &args, 3, mockEncodeState) == kIOReturnSuccess);
        assert(args.scalarOutputCount == 0);
        uint64_t badIn = 1;
        args.scalarInput = &badIn;
        args.scalarInputCount = 1;
        assert(dispatchReadOnlyMethod(0, &args, 3, mockEncodeState) == kIOReturnBadArgument);
    }

    // Selector 7: aks_get_lock_state -> 4 for {0, -2, -3, -6}, kIOReturnNotFound for -1 / -501.
    for (int32_t h : {0, -2, -3, -6}) {
        uint64_t in = static_cast<uint64_t>(static_cast<int64_t>(h));
        uint64_t out = 0;
        MockArgs args;
        args.scalarInput = &in;
        args.scalarInputCount = 1;
        args.scalarOutput = &out;
        args.scalarOutputCount = 1;
        assert(dispatchReadOnlyMethod(7, &args, 3, mockEncodeState) == kIOReturnSuccess);
        assert(out == 4ULL);  // bit 2 set (unlockedSinceBoot), bit 0 clear (not locked)
    }
    for (int32_t h : {-1, -4, -501, 501}) {
        uint64_t in = static_cast<uint64_t>(static_cast<int64_t>(h));
        uint64_t out = 0xdeadULL;
        MockArgs args;
        args.scalarInput = &in;
        args.scalarInputCount = 1;
        args.scalarOutput = &out;
        args.scalarOutputCount = 1;
        assert(dispatchReadOnlyMethod(7, &args, 3, mockEncodeState) == kIOReturnNotFound);
        assert(out == 0xdeadULL);
    }

    // Selectors 17 & 35: aks_get_(extended_)device_state for both sls=3 (mode 1) and sls=0 (mode 2).
    for (uint32_t sel : {17u, 35u}) {
        for (uint32_t sls : {3u, 0u}) {
            uint64_t in = static_cast<uint64_t>(static_cast<int64_t>(-3));
            MockDescriptor desc;
            MockArgs args;
            args.scalarInput = &in;
            args.scalarInputCount = 1;
            args.structureOutputDescriptor = &desc;
            assert(dispatchReadOnlyMethod(sel, &args, sls, mockEncodeState) == kIOReturnSuccess);
            assert(desc.prepareCalls == 1 && desc.completeCalls == 1 && desc.wireBalance == 0);
            uint64_t ss = 99, gotSls = 99, bh = 99;
            assert(derLookupInt(desc.buf, args.structureOutputDescriptorSize, "ss", ss) && ss == 4);
            assert(derLookupInt(desc.buf, args.structureOutputDescriptorSize, "sls", gotSls) &&
                   gotSls == sls);
            assert(derLookupInt(desc.buf, args.structureOutputDescriptorSize, "bh", bh) && bh == 0);
        }
        // Per-user -501 and -1 return kIOReturnNotFound without preparing descriptor.
        for (int32_t badH : {-1, -501}) {
            uint64_t in = static_cast<uint64_t>(static_cast<int64_t>(badH));
            MockDescriptor desc;
            MockArgs args;
            args.scalarInput = &in;
            args.scalarInputCount = 1;
            args.structureOutputDescriptor = &desc;
            assert(dispatchReadOnlyMethod(sel, &args, 3, mockEncodeState) == kIOReturnNotFound);
            assert(desc.prepareCalls == 0 && desc.completeCalls == 0);
        }
    }

    // Selector 31: aks_get_configuration -> static 11-byte DER SET {"gp": 0} over OOL descriptor.
    {
        uint64_t in = static_cast<uint64_t>(static_cast<int64_t>(-3));
        MockDescriptor desc;
        MockArgs args;
        args.scalarInput = &in;
        args.scalarInputCount = 1;
        args.structureOutputDescriptor = &desc;
        assert(dispatchReadOnlyMethod(31, &args, 3, mockEncodeState) == kIOReturnSuccess);
        assert(desc.prepareCalls == 1 && desc.completeCalls == 1 && desc.wireBalance == 0);
        assert(args.structureOutputDescriptorSize == 11);
        assert(memcmp(desc.buf, kDefaultConfigDer, 11) == 0);
        uint64_t gp = 99;
        assert(derLookupInt(desc.buf, 11, "gp", gp) && gp == 0);

        // Per-user handle rejected with kIOReturnNotFound.
        uint64_t userH = static_cast<uint64_t>(static_cast<int64_t>(-501));
        MockDescriptor desc2;
        args.scalarInput = &userH;
        args.structureOutputDescriptor = &desc2;
        assert(dispatchReadOnlyMethod(31, &args, 3, mockEncodeState) == kIOReturnNotFound);
        assert(desc2.prepareCalls == 0);

        // Reject non-empty structure input on selector 31.
        uint8_t dummy = 0;
        args.scalarInput = &in;
        args.structureInput = &dummy;
        args.structureInputSize = 1;
        assert(dispatchReadOnlyMethod(31, &args, 3, mockEncodeState) == kIOReturnBadArgument);
    }
}

}  // namespace

int main() {
    testBootArgParsing();
    testHandleAllowlist();
    testWriteOutputBalanced();
    testStrict5SelectorDispatch();
    printf("gaokun_aks_state_host: all checks passed\n");
    return 0;
}
