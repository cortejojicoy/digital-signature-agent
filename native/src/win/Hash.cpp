#include <windows.h>
#include <bcrypt.h>

#include "../common/encoding.h"

namespace ks {

Bytes sha256(const Bytes& data) {
    Bytes out(32);
    NTSTATUS status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
                                 const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()),
                                 out.data(), static_cast<ULONG>(out.size()));
    if (status < 0) throw Error(ErrorCode::Internal, "BCryptHash failed");
    return out;
}

// BCRYPT_HMAC_SHA256_ALG_HANDLE is a Windows 10+ pseudo-handle, like the one above.
Bytes hmacSha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    NTSTATUS status = BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE,
                                 const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()),
                                 const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()),
                                 out.data(), static_cast<ULONG>(out.size()));
    if (status < 0) throw Error(ErrorCode::Internal, "BCryptHash (HMAC-SHA256) failed");
    return out;
}

}  // namespace ks
