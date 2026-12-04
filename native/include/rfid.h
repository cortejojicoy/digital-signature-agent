// Platform-neutral RFID reader interface (rfid-uplb-binding-plan.html).
//
// A Tap carries the card's raw UID, but it never leaves the addon: addon.cc
// passes it to cardDigest() on the worker thread and wipes it. JavaScript
// and the server only ever see the salted digest.
//
// Two kinds of USB reader are supported:
//   - PC/SC (CCID) readers, through PCSC.framework / WinSCard. The UID comes
//     from the PC/SC part 3 GET DATA pseudo-APDU (FF CA 00 00 00).
//   - Keyboard-type readers ("keyboard wedges") that type the card number and
//     Enter. They are read as raw HID input from allow-listed devices only.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace rfid {

using Bytes = std::vector<uint8_t>;
using Millis = std::chrono::milliseconds;

enum class Transport { Pcsc, HidWedge };

enum class CardType {
    MifareClassic1K,
    MifareClassic4K,
    MifareUltralight,
    Iso14443_4,  // DESFire, other smart cards, phones in card emulation
    Unknown,     // includes every keyboard-type read
};

struct Reader {
    std::string id;    // PC/SC reader name, or "vid:pid" (lowercase hex) for HID
    std::string name;  // what the user sees
    Transport transport = Transport::Pcsc;
};

struct Tap {
    Reader reader;
    CardType type = CardType::Unknown;
    Bytes uid;               // 4, 7 or 10 bytes (PC/SC), or the typed characters (HID)
    Bytes atr;               // empty for keyboard-type readers
    bool randomUid = false;  // 4-byte UID starting 0x08: different on every tap
};

class Cancel {
public:
    void cancel() { flag_.store(true); }
    void reset() { flag_.store(false); }
    bool requested() const { return flag_.load(); }

private:
    std::atomic<bool> flag_{false};
};

// A reader problem the user can act on (unplugged mid-read, another app holds
// the card, missing permission). addon.cc reports it as E_READER.
struct RfidError : std::runtime_error {
    long code;  // SCARD_* / IOReturn / GetLastError, 0 if none
    // The backend can't work at all right now (say, a missing permission), as
    // opposed to one failed read. waitForTap() keeps waiting on the others.
    bool backendUnavailable = false;
    explicit RfidError(const std::string& what, long code = 0) : std::runtime_error(what), code(code) {}
};

class ReaderBackend {
public:
    virtual ~ReaderBackend() = default;
    virtual std::vector<Reader> list() = 0;
    // Remembers which cards are on the readers now. They are not taps.
    virtual void arm() = 0;
    // A card that arrived since arm(), or nullopt after about `slice`.
    virtual std::optional<Tap> poll(Millis slice) = 0;
};

// "vid:pid" in lowercase hex, e.g. "ffff:0035". false for anything else.
bool parseVidPid(const std::string& id, uint16_t& vid, uint16_t& pid);
std::string formatVidPid(uint16_t vid, uint16_t pid);

std::unique_ptr<ReaderBackend> makePcscBackend();

// Keyboard-type readers. `allowed` holds "vid:pid" ids chosen by the user; an
// empty list gives a backend that lists nothing and never taps, and touches
// no HID device (so no Input Monitoring prompt on macOS).
std::unique_ptr<ReaderBackend> makeHidWedgeBackend(const std::vector<std::string>& allowed);

// The allow-listed keyboard-type readers plugged in now. Enumerates only: it
// opens no device (no Input Monitoring prompt on macOS).
std::vector<Reader> listHidReaders(const std::vector<std::string>& allowed);

// Every USB keyboard-class device plugged in now, card reader or not.
// Enumerates only (no Input Monitoring prompt on macOS); the agent picks the
// ones that look like card readers (src/main/rfid.ts looksLikeCardReader).
std::vector<Reader> listHidKeyboards();

// Set-up for a keyboard-type reader: listens to every keyboard, without
// taking any of them over, for a burst of at least 8 card characters and
// Enter typed faster than a person can. Returns that device, or nullopt on
// timeout or cancel.
std::optional<Reader> identifyHidReader(Millis timeout, const Cancel& cancel);

// macOS's Input Monitoring permission, which reading a keyboard-type reader
// needs. Windows needs none (NotNeeded). No app can turn it on for itself:
// requestInputMonitoring() shows the system prompt the first time (Unknown),
// and after that the user turns it on in System Settings.
enum class InputAccess { NotNeeded, Granted, Denied, Unknown };
InputAccess inputMonitoringAccess();
// Shows the system prompt while the answer is Unknown; true when granted.
// Doesn't wait for the user: poll inputMonitoringAccess() for the answer.
bool requestInputMonitoring();

// A backend that taps `uid` once, 300 ms after arm(), on a reader called
// "Simulated reader". For development without hardware (KUKUX_RFID_FAKE_UID).
std::unique_ptr<ReaderBackend> makeFakeBackend(const Bytes& uid);

// Arms every backend, then polls them in turn until a tap, the timeout or cancel.
// A backend that throws backendUnavailable is dropped; its error is rethrown
// only if no backend is left, or on timeout. Any other RfidError (a failed
// read) is rethrown at once, so the user can tap again.
std::optional<Tap> waitForTap(const std::vector<ReaderBackend*>& backends, Millis timeout, const Cancel& cancel);

// HMAC-SHA256(salt, "kukux-rfid-v1|" || uid) as 64 lowercase hex characters.
// salt: 16 to 64 bytes.
std::string cardDigest(const Bytes& salt, const Bytes& uid);

CardType classifyAtr(const Bytes& atr);
const char* cardTypeName(CardType type);

// Keyboard-type reader input: collects one device's characters and completes
// on Enter. A gap longer than `maxGap` between keys, or any other key, starts
// over, so ordinary typing is not taken for a card.
class KeyBurst {
public:
    static constexpr size_t kMinChars = 8;
    static constexpr size_t kMaxChars = 32;

    explicit KeyBurst(Millis maxGap) : maxGap_(maxGap) {}

    // `c`: '0'-'9' or 'A'-'F' for a card character, '\n' for Enter, 0 for any
    // other key. Returns the characters when Enter completes a burst.
    std::optional<std::string> key(char c, std::chrono::steady_clock::time_point at);
    void clear() { chars_.clear(); }

private:
    Millis maxGap_;
    std::string chars_;
    std::chrono::steady_clock::time_point last_{};
};

}  // namespace rfid
