// Shared RFID helpers: waiting on several backends, ATR classification,
// keyboard-type bursts and the simulated reader (rfid-uplb-binding-plan.html).
#include "rfid.h"

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <thread>

namespace rfid {

std::optional<Tap> waitForTap(const std::vector<ReaderBackend*>& backends, Millis timeout, const Cancel& cancel) {
    std::vector<ReaderBackend*> live;
    std::optional<RfidError> unavailable;
    for (auto* b : backends) {
        if (!b) continue;
        try {
            b->arm();
            live.push_back(b);
        } catch (const RfidError& e) {
            if (!e.backendUnavailable) throw;
            if (!unavailable) unavailable = e;
        }
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!cancel.requested() && std::chrono::steady_clock::now() < deadline) {
        if (live.empty()) {
            if (unavailable) throw *unavailable;
            std::this_thread::sleep_for(Millis(100));
            continue;
        }
        for (size_t i = 0; i < live.size();) {
            try {
                if (auto tap = live[i]->poll(Millis(100))) return tap;
                ++i;
            } catch (const RfidError& e) {
                if (!e.backendUnavailable) throw;
                if (!unavailable) unavailable = e;
                live.erase(live.begin() + static_cast<std::ptrdiff_t>(i));
            }
            if (cancel.requested()) break;
        }
    }
    if (unavailable && !cancel.requested()) throw *unavailable;
    return std::nullopt;
}

// Contactless cards get a synthetic ATR from the reader (PC/SC part 3):
//   3B 8F 80 01 80 4F 0C A0 00 00 03 06 SS NN NN 00 00 00 00 TCK
// NN NN names a storage card. Other 3B 8x 80 01 ATRs are ISO 14443-4 cards.
CardType classifyAtr(const Bytes& atr) {
    static const uint8_t kRid[] = {0xA0, 0x00, 0x00, 0x03, 0x06};
    if (atr.size() >= 15 && atr[0] == 0x3B && atr[4] == 0x80 && atr[5] == 0x4F &&
        std::equal(std::begin(kRid), std::end(kRid), atr.begin() + 7)) {
        switch ((atr[13] << 8) | atr[14]) {
            case 0x0001: return CardType::MifareClassic1K;
            case 0x0002: return CardType::MifareClassic4K;
            case 0x0003: return CardType::MifareUltralight;
            default: return CardType::Unknown;
        }
    }
    if (atr.size() >= 4 && atr[0] == 0x3B && (atr[1] & 0xF0) == 0x80 && atr[2] == 0x80 && atr[3] == 0x01)
        return CardType::Iso14443_4;
    return CardType::Unknown;
}

const char* cardTypeName(CardType type) {
    switch (type) {
        case CardType::MifareClassic1K: return "mifare_classic_1k";
        case CardType::MifareClassic4K: return "mifare_classic_4k";
        case CardType::MifareUltralight: return "mifare_ultralight";
        case CardType::Iso14443_4: return "iso14443_4";
        case CardType::Unknown: break;
    }
    return "unknown";
}

bool parseVidPid(const std::string& id, uint16_t& vid, uint16_t& pid) {
    if (id.size() != 9 || id[4] != ':') return false;
    auto hex4 = [&](size_t at, uint16_t& out) {
        uint16_t v = 0;
        for (size_t i = at; i < at + 4; ++i) {
            const char c = id[i];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else return false;
            v = static_cast<uint16_t>((v << 4) | d);
        }
        out = v;
        return true;
    };
    return hex4(0, vid) && hex4(5, pid);
}

std::string formatVidPid(uint16_t vid, uint16_t pid) {
    char buf[10];
    std::snprintf(buf, sizeof buf, "%04x:%04x", vid, pid);
    return buf;
}

std::optional<std::string> KeyBurst::key(char c, std::chrono::steady_clock::time_point at) {
    if (!chars_.empty() && at - last_ > maxGap_) chars_.clear();
    last_ = at;
    if (c == '\n') {
        std::optional<std::string> done;
        if (chars_.size() >= kMinChars) done = chars_;
        chars_.clear();
        return done;
    }
    const bool card = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
    if (!card || chars_.size() >= kMaxChars) {
        chars_.clear();
        return std::nullopt;
    }
    chars_.push_back(c);
    return std::nullopt;
}

namespace {

class FakeBackend final : public ReaderBackend {
public:
    explicit FakeBackend(Bytes uid) : uid_(std::move(uid)) {}

    std::vector<Reader> list() override { return {reader()}; }

    void arm() override {
        armedAt_ = std::chrono::steady_clock::now();
        tapped_ = false;
    }

    std::optional<Tap> poll(Millis slice) override {
        std::this_thread::sleep_for(std::min(slice, Millis(50)));
        if (tapped_ || std::chrono::steady_clock::now() - armedAt_ < Millis(300)) return std::nullopt;
        tapped_ = true;
        Tap t;
        t.reader = reader();
        t.uid = uid_;
        t.type = CardType::Unknown;
        t.randomUid = uid_.size() == 4 && uid_[0] == 0x08;
        return t;
    }

private:
    static Reader reader() { return {"simulated", "Simulated reader", Transport::Pcsc}; }

    Bytes uid_;
    std::chrono::steady_clock::time_point armedAt_{};
    bool tapped_ = false;
};

}  // namespace

std::unique_ptr<ReaderBackend> makeFakeBackend(const Bytes& uid) { return std::make_unique<FakeBackend>(uid); }

}  // namespace rfid
