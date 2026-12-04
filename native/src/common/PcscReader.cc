// PC/SC backend shared by macOS (PCSC.framework) and Windows (WinSCard)
// (rfid-uplb-binding-plan.html, "PC/SC backend").
//
//   - Readers plugged in or out: the reader list is re-read every 5th poll
//     (every poll while there is none). A new reader is learned before it is
//     watched, so a card already resting on it is not a tap.
//   - Card arrival: SCardGetStatusChange, at most `slice` per poll. A tap is a
//     reader going from empty to SCARD_STATE_PRESENT.
//   - UID: the PC/SC part 3 GET DATA pseudo-APDU, which contactless readers
//     answer themselves whatever the card.
//   - Windows stops the Smart Card service when the last reader leaves, which
//     kills the context; it is dropped and re-established on a later poll.
#include "rfid.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <thread>

#if defined(_WIN32)
#include <windows.h>
#include <winscard.h>
using ReaderState = SCARD_READERSTATEA;  // UNICODE is defined: use the A forms
static LONG listReaders(SCARDCONTEXT c, char* buf, DWORD* len) { return SCardListReadersA(c, nullptr, buf, len); }
static LONG statusChange(SCARDCONTEXT c, DWORD ms, ReaderState* s, DWORD n) { return SCardGetStatusChangeA(c, ms, s, n); }
static LONG connectCard(SCARDCONTEXT c, const char* r, SCARDHANDLE* h, DWORD* p) {
    return SCardConnectA(c, r, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, h, p);
}
#else
#if defined(__APPLE__)
#include <PCSC/winscard.h>
#include <PCSC/wintypes.h>
#else
#include <winscard.h>  // pcsc-lite
#endif
using ReaderState = SCARD_READERSTATE;
static LONG listReaders(SCARDCONTEXT c, char* buf, DWORD* len) { return SCardListReaders(c, nullptr, buf, len); }
static LONG statusChange(SCARDCONTEXT c, DWORD ms, ReaderState* s, DWORD n) { return SCardGetStatusChange(c, ms, s, n); }
static LONG connectCard(SCARDCONTEXT c, const char* r, SCARDHANDLE* h, DWORD* p) {
    return SCardConnect(c, r, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, h, p);
}
#endif

namespace rfid {
namespace {

const uint8_t kGetUid[] = {0xFF, 0xCA, 0x00, 0x00, 0x00};  // PC/SC part 3 GET DATA

// LONG is int32_t on macOS but the SCARD_* constants are unsigned: compare as 32-bit codes.
bool is(LONG rv, unsigned long code) { return static_cast<uint32_t>(rv) == static_cast<uint32_t>(code); }

bool serviceGone(LONG rv) {
    return is(rv, SCARD_E_NO_SERVICE) || is(rv, SCARD_E_SERVICE_STOPPED) || is(rv, SCARD_E_INVALID_HANDLE);
}

[[noreturn]] void fail(const char* what, LONG rv) {
    char buf[160];
    std::snprintf(buf, sizeof buf, "%s failed (0x%08X)", what, static_cast<unsigned>(static_cast<uint32_t>(rv)));
    throw RfidError(buf, static_cast<long>(static_cast<uint32_t>(rv)));
}

void check(LONG rv, const char* what) {
    if (!is(rv, SCARD_S_SUCCESS)) fail(what, rv);
}

class PcscBackend final : public ReaderBackend {
public:
    ~PcscBackend() override { release(); }

    std::vector<Reader> list() override {
        ensureContext();
        std::vector<Reader> out;
        for (auto& n : names()) out.push_back({n, n, Transport::Pcsc});
        return out;
    }

    void arm() override {
        ensureContext();
        names_.clear();
        states_.clear();
        syncReaders();  // every reader starts UNAWARE and is learned
    }

    std::optional<Tap> poll(Millis slice) override {
        ensureContext();
        if (hasCtx_ && (states_.empty() || ++ticks_ % 5 == 0)) syncReaders();
        if (!hasCtx_ || states_.empty()) {
            std::this_thread::sleep_for(slice);
            return std::nullopt;
        }
        LONG rv = statusChange(ctx_, static_cast<DWORD>(slice.count()), states_.data(), static_cast<DWORD>(states_.size()));
        if (is(rv, SCARD_E_TIMEOUT)) return std::nullopt;
        if (serviceGone(rv)) {
            release();
            return std::nullopt;
        }
        if (is(rv, SCARD_E_UNKNOWN_READER)) {  // unplugged during the wait
            names_.clear();
            syncReaders();
            return std::nullopt;
        }
        check(rv, "SCardGetStatusChange");

        for (auto& s : states_) {
            const bool had = (s.dwCurrentState & SCARD_STATE_PRESENT) != 0;
            const bool has = (s.dwEventState & SCARD_STATE_PRESENT) != 0;
            const bool mute = (s.dwEventState & SCARD_STATE_MUTE) != 0;
            s.dwCurrentState = s.dwEventState & ~static_cast<DWORD>(SCARD_STATE_CHANGED);
            if (has && !had && !mute) return readTap(s);
        }
        return std::nullopt;
    }

private:
    void ensureContext() {
        if (hasCtx_) return;
        LONG rv = SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &ctx_);
        if (is(rv, SCARD_S_SUCCESS)) {
            hasCtx_ = true;
            return;
        }
        // Windows: no reader plugged in, so no service yet. Try again next poll.
        if (!serviceGone(rv)) fail("SCardEstablishContext", rv);
    }

    void release() {
        if (hasCtx_) SCardReleaseContext(ctx_);
        hasCtx_ = false;
        states_.clear();
        names_.clear();
    }

    std::vector<std::string> names() {
        if (!hasCtx_) return {};
        DWORD len = 0;
        LONG rv = listReaders(ctx_, nullptr, &len);
        if (is(rv, SCARD_E_NO_READERS_AVAILABLE)) return {};
        if (serviceGone(rv)) {
            release();
            return {};
        }
        check(rv, "SCardListReaders");
        std::string buf(len + 1, '\0');
        rv = listReaders(ctx_, buf.data(), &len);
        if (is(rv, SCARD_E_NO_READERS_AVAILABLE)) return {};
        if (serviceGone(rv)) {
            release();
            return {};
        }
        check(rv, "SCardListReaders");
        std::vector<std::string> out;  // multi-string: "a\0b\0\0"
        for (const char* p = buf.c_str(); *p; p += std::strlen(p) + 1) out.emplace_back(p);
        return out;
    }

    // Rebuilds the watch list when readers come or go. Known readers keep
    // their state; new ones are learned, so a card already on them is not a tap.
    void syncReaders() {
        std::vector<std::string> now = names();
        if (!hasCtx_) return;
        if (now == names_ && states_.size() == names_.size()) return;
        std::vector<DWORD> known(now.size(), SCARD_STATE_UNAWARE);
        for (size_t i = 0; i < now.size(); ++i)
            for (auto& s : states_)
                if (s.szReader && now[i] == s.szReader) known[i] = s.dwCurrentState;
        names_ = std::move(now);
        states_.assign(names_.size(), ReaderState{});
        for (size_t i = 0; i < names_.size(); ++i) {
            states_[i].szReader = names_[i].c_str();
            states_[i].dwCurrentState = known[i];
        }
        if (states_.empty()) return;
        // UNAWARE entries make this return at once with their current state.
        LONG rv = statusChange(ctx_, 0, states_.data(), static_cast<DWORD>(states_.size()));
        if (serviceGone(rv)) {
            release();
            return;
        }
        for (auto& s : states_)
            if (s.dwCurrentState == SCARD_STATE_UNAWARE)
                s.dwCurrentState = s.dwEventState & ~static_cast<DWORD>(SCARD_STATE_CHANGED);
    }

    Tap readTap(const ReaderState& s) {
        Tap t;
        t.reader = {s.szReader, s.szReader, Transport::Pcsc};
        const size_t atrLen = std::min<size_t>(s.cbAtr, sizeof s.rgbAtr);
        t.atr.assign(s.rgbAtr, s.rgbAtr + atrLen);
        t.type = classifyAtr(t.atr);
        t.uid = readUid(s.szReader);
        t.randomUid = t.uid.size() == 4 && t.uid[0] == 0x08;
        return t;
    }

    Bytes readUid(const char* reader) {
        SCARDHANDLE card{};
        DWORD proto{};
        LONG rv = connectCard(ctx_, reader, &card, &proto);
        if (is(rv, SCARD_E_SHARING_VIOLATION)) throw RfidError("Another app is using the card reader. Close it and tap again.", rv);
        if (is(rv, SCARD_W_REMOVED_CARD) || is(rv, SCARD_E_NO_SMARTCARD))
            throw RfidError("The card was lifted too soon. Hold it on the reader for a moment.", rv);
        check(rv, "SCardConnect");
        struct Leave {
            SCARDHANDLE h;
            ~Leave() { SCardDisconnect(h, SCARD_LEAVE_CARD); }
        } leave{card};

        const SCARD_IO_REQUEST* pci = proto == SCARD_PROTOCOL_T0 ? SCARD_PCI_T0 : SCARD_PCI_T1;
        uint8_t resp[258];
        DWORD len = sizeof resp;
        rv = SCardTransmit(card, pci, kGetUid, static_cast<DWORD>(sizeof kGetUid), nullptr, resp, &len);
        if (is(rv, SCARD_W_REMOVED_CARD) || is(rv, SCARD_E_NO_SMARTCARD))
            throw RfidError("The card was lifted too soon. Hold it on the reader for a moment.", rv);
        check(rv, "SCardTransmit");
        if (len < 2 || resp[len - 2] != 0x90 || resp[len - 1] != 0x00)
            throw RfidError("This reader does not report card numbers (GET DATA). Use a contactless PC/SC reader.");
        Bytes uid(resp, resp + len - 2);
        if (uid.empty() || uid.size() > 10) throw RfidError("The card returned an unexpected UID length.");
        return uid;
    }

    SCARDCONTEXT ctx_{};
    bool hasCtx_ = false;
    unsigned ticks_ = 0;
    std::vector<std::string> names_;  // owns the strings szReader points into
    std::vector<ReaderState> states_;
};

}  // namespace

std::unique_ptr<ReaderBackend> makePcscBackend() { return std::make_unique<PcscBackend>(); }

}  // namespace rfid
