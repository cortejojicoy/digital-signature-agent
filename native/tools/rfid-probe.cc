// rfid-probe: what is on this card? (rfid-uplb-binding-plan.html, "Testing")
//
// Run it on a sample of real ID cards before writing a binding policy. It
// answers three questions: which chip the card carries, how long its UID is,
// and whether the UID stays the same between taps (some cards show a new
// random UID every time, and those cannot be bound by UID).
//
// It prints the UID's length, never the UID itself, so its report can be
// shared safely.
//
//   npm run build:probe        (macOS: c++ ... -framework PCSC)
//   native/build/rfid-probe
//
// Windows (Developer Command Prompt):
//   cl /std:c++17 /EHsc /DUNICODE /D_UNICODE /DNOMINMAX /Inative\include /Inative\src ^
//      native\tools\rfid-probe.cc native\src\common\Rfid.cc native\src\common\PcscReader.cc ^
//      winscard.lib /Fe:rfid-probe.exe
#include <cstdio>
#include <string>

#include "rfid.h"

static std::string hex(const rfid::Bytes& b) {
    static const char* d = "0123456789ABCDEF";
    std::string s;
    for (uint8_t x : b) {
        s += d[x >> 4];
        s += d[x & 15];
        s += ' ';
    }
    return s.empty() ? "(none)" : s;
}

int main() {
    try {
        auto pcsc = rfid::makePcscBackend();
        auto readers = pcsc->list();
        if (readers.empty()) {
            std::puts("No PC/SC reader found. Plug one in and run again.");
            return 1;
        }
        for (auto& r : readers) std::printf("reader: %s\n", r.name.c_str());

        rfid::Cancel never;
        rfid::Bytes first;
        for (int i = 1; i <= 2; ++i) {
            std::printf("\nTap the card (%d of 2), then lift it.\n", i);
            std::fflush(stdout);
            auto tap = rfid::waitForTap({pcsc.get()}, rfid::Millis(30000), never);
            if (!tap) {
                std::puts("Timed out.");
                return 2;
            }
            std::printf("reader: %s\nATR:    %s\ntype:   %s\nUID:    %zu bytes%s\n", tap->reader.name.c_str(),
                        hex(tap->atr).c_str(), rfid::cardTypeName(tap->type), tap->uid.size(),
                        tap->randomUid ? " (random: changes on every tap)" : "");
            if (i == 1) {
                first = tap->uid;
            } else {
                std::puts(first == tap->uid ? "\nResult: the UID is stable, so this card can be bound."
                                            : "\nResult: the UID changed between taps, so this card cannot be bound by UID.");
            }
        }
        return 0;
    } catch (const rfid::RfidError& e) {
        std::fprintf(stderr, "Reader error: %s\n", e.what());
        return 3;
    }
}
