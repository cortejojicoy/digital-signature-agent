// The card digest (rfid-uplb-binding-plan.html, "Card digest"). The raw UID
// is only ever an input here; callers wipe it afterwards.
#include "common/encoding.h"
#include "rfid.h"

namespace rfid {

std::string cardDigest(const Bytes& salt, const Bytes& uid) {
    if (salt.size() < 16 || salt.size() > 64) throw RfidError("the card salt must be 16 to 64 bytes");
    if (uid.empty()) throw RfidError("the card returned an empty UID");
    static constexpr char kDomain[] = "kukux-rfid-v1|";
    Bytes msg(kDomain, kDomain + sizeof kDomain - 1);
    msg.insert(msg.end(), uid.begin(), uid.end());
    std::string hex = ks::hexEncode(ks::hmacSha256(salt, msg));
    ks::secureZero(msg);
    return hex;
}

}  // namespace rfid
