// N-API binding for the key store (desktop-agent-plan.md §4.2).
//
// Every call runs on a Napi::AsyncWorker and resolves a Promise, because
// sign() blocks while the Touch ID / Hello prompt is up and must not freeze
// the Electron main loop. Calls are serialised with one mutex, so at most one
// OS prompt is shown at a time.
//
// RFID calls (rfid-uplb-binding-plan.html) don't take that mutex: a tap can
// take a minute and the key store has to stay usable meanwhile. They have
// their own, so only one reader wait runs at a time.

#include <napi.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <regex>
#include <string>

#include "common/encoding.h"
#include "keystore.h"
#include "rfid.h"

namespace {

using ks::Bytes;

std::mutex g_mutex;
std::unique_ptr<ks::KeyStore> g_store;
std::mutex g_rfidMutex;
rfid::Cancel g_rfidCancel;

ks::Backend backendFromEnv() {
    const char* value = std::getenv("KUKUX_KEYSTORE_BACKEND");
    if (value && std::string(value) == "software") return ks::Backend::Software;
    return ks::Backend::Auto;
}

ks::KeyStore& store() {
    if (!g_store) g_store = ks::createPlatformKeyStore(backendFromEnv());
    return *g_store;
}

const char* protectionName(ks::Protection p) {
    switch (p) {
        case ks::Protection::SecureEnclave: return "secure_enclave";
        case ks::Protection::Tpm: return "tpm";
        case ks::Protection::Software: return "software";
    }
    return "software";
}

const char* algorithmName(ks::Algorithm a) {
    return a == ks::Algorithm::RS256 ? "RS256" : "ES256";
}

Napi::Buffer<uint8_t> toBuffer(Napi::Env env, const Bytes& bytes) {
    return Napi::Buffer<uint8_t>::Copy(env, bytes.data(), bytes.size());
}

Napi::Object keyInfoToJs(Napi::Env env, const ks::KeyInfo& info) {
    Napi::Object o = Napi::Object::New(env);
    o.Set("keyId", info.keyId);
    o.Set("algorithm", algorithmName(info.algorithm));
    o.Set("spki", toBuffer(env, info.spki));
    o.Set("protection", protectionName(info.protection));
    o.Set("userPresence", info.userPresence);
    return o;
}

// Key ids end up in keychain tags and CNG key names.
std::string requireKeyId(const Napi::Value& value) {
    static const std::regex kPattern("^[A-Za-z0-9._-]{1,128}$");
    if (!value.IsString()) throw Napi::TypeError::New(value.Env(), "keyId must be a string");
    std::string id = value.As<Napi::String>().Utf8Value();
    if (!std::regex_match(id, kPattern)) {
        throw Napi::TypeError::New(value.Env(), "keyId must match [A-Za-z0-9._-]{1,128}");
    }
    return id;
}

// Runs `work` on the libuv thread pool; `done` builds the JS result.
// `keyLock`: hold g_mutex while it runs (every key store call, not RFID).
class Worker final : public Napi::AsyncWorker {
public:
    using Work = std::function<void()>;
    using Done = std::function<Napi::Value(Napi::Env)>;

    Worker(Napi::Env env, Work work, Done done, bool keyLock = true)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)),
          work_(std::move(work)), done_(std::move(done)), keyLock_(keyLock) {}

    Napi::Promise promise() { return deferred_.Promise(); }

    void Execute() override {
        try {
            std::unique_lock<std::mutex> lock(g_mutex, std::defer_lock);
            if (keyLock_) lock.lock();
            work_();
        } catch (const rfid::RfidError& e) {
            code_ = "E_READER";
            SetError(e.what());
        } catch (const ks::Error& e) {
            code_ = e.codeName();
            SetError(e.what());
        } catch (const std::exception& e) {
            code_ = "E_INTERNAL";
            SetError(e.what());
        }
    }

    void OnOK() override { deferred_.Resolve(done_(Env())); }

    void OnError(const Napi::Error& error) override {
        Napi::Error err = Napi::Error::New(Env(), error.Message());
        err.Set("code", code_);
        deferred_.Reject(err.Value());
    }

private:
    Napi::Promise::Deferred deferred_;
    Work work_;
    Done done_;
    bool keyLock_;
    std::string code_;
};

Napi::Value queue(Napi::Env env, Worker::Work work, Worker::Done done) {
    auto* worker = new Worker(env, std::move(work), std::move(done));
    Napi::Promise promise = worker->promise();
    worker->Queue();
    return promise;
}

// RFID work: g_rfidMutex instead of the key store's g_mutex.
Napi::Value queueRfid(Napi::Env env, Worker::Work work, Worker::Done done) {
    auto locked = [work = std::move(work)] {
        std::lock_guard<std::mutex> lock(g_rfidMutex);
        work();
    };
    auto* worker = new Worker(env, std::move(locked), std::move(done), /*keyLock=*/false);
    Napi::Promise promise = worker->promise();
    worker->Queue();
    return promise;
}

Napi::Value Capabilities(const Napi::CallbackInfo& info) {
    auto caps = std::make_shared<ks::Capabilities>();
    return queue(
        info.Env(), [caps] { *caps = store().capabilities(); },
        [caps](Napi::Env env) {
            Napi::Object o = Napi::Object::New(env);
            o.Set("hardware", caps->hardware);
            o.Set("userPresence", caps->userPresence);
            o.Set("attestation", caps->attestation);
            o.Set("pkcs12", caps->pkcs12);
            return o;
        });
}

Napi::Value CreateKey(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!info[0].IsObject()) throw Napi::TypeError::New(env, "createKey expects an options object");
    Napi::Object o = info[0].As<Napi::Object>();
    ks::CreateOptions opts;
    opts.keyId = requireKeyId(o.Get("keyId"));
    opts.requireUserPresence = o.Get("requireUserPresence").ToBoolean();
    opts.biometryOnly = o.Has("biometryOnly") && o.Get("biometryOnly").ToBoolean();

    auto result = std::make_shared<ks::KeyInfo>();
    return queue(
        env, [opts, result] { *result = store().create(opts); },
        [result](Napi::Env env) -> Napi::Value { return keyInfoToJs(env, *result); });
}

Napi::Value FindKey(const Napi::CallbackInfo& info) {
    std::string keyId = requireKeyId(info[0]);
    auto result = std::make_shared<std::optional<ks::KeyInfo>>();
    return queue(
        info.Env(), [keyId, result] { *result = store().find(keyId); },
        [result](Napi::Env env) -> Napi::Value {
            if (!*result) return env.Null();
            return keyInfoToJs(env, **result);
        });
}

std::string requirePassword(const Napi::Value& value);

Napi::Value Sign(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    std::string keyId = requireKeyId(info[0]);
    if (!info[1].IsBuffer()) throw Napi::TypeError::New(env, "message must be a Buffer");
    auto buf = info[1].As<Napi::Buffer<uint8_t>>();
    Bytes message(buf.Data(), buf.Data() + buf.Length());
    if (!info[2].IsString()) throw Napi::TypeError::New(env, "reason must be a string");
    std::string reason = info[2].As<Napi::String>().Utf8Value();

    // BrowserWindow.getNativeWindowHandle(): a Buffer holding the HWND on Windows.
    void* parent = nullptr;
    if (info.Length() > 3 && info[3].IsBuffer()) {
        auto handle = info[3].As<Napi::Buffer<uint8_t>>();
        if (handle.Length() >= sizeof(void*)) parent = *reinterpret_cast<void**>(handle.Data());
    }
    // An imported certificate key's password (certificate-password-pairing-plan.md §6.3).
    std::shared_ptr<std::string> password;
    if (info.Length() > 4 && info[4].IsString()) password = std::make_shared<std::string>(requirePassword(info[4]));

    auto result = std::make_shared<Bytes>();
    return queue(
        env,
        [keyId, message, reason, parent, password, result] {
            if (password) {
                struct Wipe {
                    std::shared_ptr<std::string> p;
                    ~Wipe() { ks::secureZero(*p); }
                } wipe{password};
                *result = store().signCertificate(keyId, message, *password);
            } else {
                *result = store().sign(keyId, message, reason, parent);
            }
        },
        [result](Napi::Env env) -> Napi::Value { return toBuffer(env, *result); });
}

Napi::Value Attest(const Napi::CallbackInfo& info) {
    std::string keyId = requireKeyId(info[0]);
    auto result = std::make_shared<std::optional<ks::Attestation>>();
    return queue(
        info.Env(), [keyId, result] { *result = store().attest(keyId); },
        [result](Napi::Env env) -> Napi::Value {
            if (!*result) return env.Null();
            const auto& a = **result;
            Napi::Object o = Napi::Object::New(env);
            o.Set("format", a.format);
            o.Set("statement", toBuffer(env, a.statement));
            Napi::Array chain = Napi::Array::New(env, a.chain.size());
            for (size_t i = 0; i < a.chain.size(); i++) chain.Set(i, toBuffer(env, a.chain[i]));
            o.Set("chain", chain);
            return o;
        });
}

Napi::Value DeleteKey(const Napi::CallbackInfo& info) {
    std::string keyId = requireKeyId(info[0]);
    return queue(
        info.Env(), [keyId] { store().remove(keyId); },
        [](Napi::Env env) -> Napi::Value { return env.Undefined(); });
}

Napi::Array chainToJs(Napi::Env env, const std::vector<Bytes>& chain) {
    Napi::Array out = Napi::Array::New(env, chain.size());
    for (size_t i = 0; i < chain.size(); i++) out.Set(i, toBuffer(env, chain[i]));
    return out;
}

void setContents(Napi::Object o, const ks::Pkcs12Contents& contents) {
    o.Set("chain", chainToJs(o.Env(), contents.chain));
    o.Set("algorithm", algorithmName(contents.algorithm));
    o.Set("keyBits", contents.keyBits);
}

// The file and its password (pkcs12-key-storage-plan.md §5.1). The private
// key never comes back to JS; only certificates and the public key do.
Bytes requirePkcs12(const Napi::Value& value) {
    if (!value.IsBuffer()) throw Napi::TypeError::New(value.Env(), "data must be a Buffer");
    auto buf = value.As<Napi::Buffer<uint8_t>>();
    if (buf.Length() == 0 || buf.Length() > ks::kMaxPkcs12Size) {
        Napi::Error err = Napi::Error::New(value.Env(), "the file is empty or larger than 64 KB");
        err.Set("code", "E_BAD_FILE");
        throw err;
    }
    return Bytes(buf.Data(), buf.Data() + buf.Length());
}

std::string requirePassword(const Napi::Value& value) {
    if (!value.IsString()) throw Napi::TypeError::New(value.Env(), "password must be a string");
    return value.As<Napi::String>().Utf8Value();
}

Napi::Value InspectPkcs12(const Napi::CallbackInfo& info) {
    auto data = std::make_shared<Bytes>(requirePkcs12(info[0]));
    auto password = std::make_shared<std::string>(requirePassword(info[1]));
    auto result = std::make_shared<ks::Pkcs12Contents>();
    return queue(
        info.Env(),
        [data, password, result] {
            struct Wipe {
                std::shared_ptr<std::string> p;
                ~Wipe() { ks::secureZero(*p); }
            } wipe{password};
            *result = store().inspectPkcs12(*data, *password);
        },
        [result](Napi::Env env) -> Napi::Value {
            Napi::Object o = Napi::Object::New(env);
            setContents(o, *result);
            return o;
        });
}

Napi::Value ImportPkcs12(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!info[0].IsObject()) throw Napi::TypeError::New(env, "importPkcs12 expects an options object");
    Napi::Object o = info[0].As<Napi::Object>();
    auto opts = std::make_shared<ks::ImportOptions>();
    opts->keyId = requireKeyId(o.Get("keyId"));
    opts->data = requirePkcs12(o.Get("data"));
    opts->password = requirePassword(o.Get("password"));

    auto result = std::make_shared<ks::ImportedCertificate>();
    return queue(
        env,
        [opts, result] {
            struct Wipe {
                std::shared_ptr<ks::ImportOptions> o;
                ~Wipe() { ks::secureZero(o->password); }
            } wipe{opts};
            *result = store().importPkcs12(*opts);
        },
        [result](Napi::Env env) -> Napi::Value {
            Napi::Object out = Napi::Object::New(env);
            setContents(out, result->contents);
            out.Set("key", keyInfoToJs(env, result->key));
            return out;
        });
}

Napi::Value VerifyCertificatePassword(const Napi::CallbackInfo& info) {
    std::string keyId = requireKeyId(info[0]);
    auto password = std::make_shared<std::string>(requirePassword(info[1]));
    return queue(
        info.Env(),
        [keyId, password] {
            struct Wipe {
                std::shared_ptr<std::string> p;
                ~Wipe() { ks::secureZero(*p); }
            } wipe{password};
            store().verifyCertificatePassword(keyId, *password);
        },
        [](Napi::Env env) -> Napi::Value { return env.Undefined(); });
}

Napi::Value DeviceInfo(const Napi::CallbackInfo& info) {
    std::string salt = info.Length() > 0 && info[0].IsString() ? info[0].As<Napi::String>().Utf8Value() : "";
    auto result = std::make_shared<ks::DeviceInfo>();
    return queue(
        info.Env(), [salt, result] { *result = ks::readDeviceInfo(salt); },
        [result](Napi::Env env) -> Napi::Value {
            Napi::Object o = Napi::Object::New(env);
            o.Set("platform", result->platform);
            o.Set("osVersion", result->osVersion);
            o.Set("model", result->model);
            o.Set("modelIdentifier", result->modelIdentifier);
            o.Set("formFactor", result->formFactor);
            o.Set("hostname", result->hostname);
            o.Set("hardwareIdHash", result->hardwareIdHash);
            if (result->chassisType > 0) o.Set("chassisType", result->chassisType);
            else o.Set("chassisType", env.Null());
            o.Set("virtual", result->isVirtual);
            return o;
        });
}

// configure({ keyDirectory }): where file-backed keys live (macOS SE blobs).
Napi::Value Configure(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!info[0].IsObject()) throw Napi::TypeError::New(env, "configure expects an options object");
    Napi::Object o = info[0].As<Napi::Object>();
    if (o.Has("keyDirectory")) {
        if (!o.Get("keyDirectory").IsString()) throw Napi::TypeError::New(env, "keyDirectory must be a string");
        std::string dir = o.Get("keyDirectory").As<Napi::String>().Utf8Value();
        const bool absolute = !dir.empty() && (dir[0] == '/' || (dir.size() > 2 && dir[1] == ':'));
        if (!absolute) {
            throw Napi::TypeError::New(env, "keyDirectory must be an absolute path");
        }
        std::lock_guard<std::mutex> lock(g_mutex);
        ks::setKeyDirectory(dir);
    }
    return env.Undefined();
}

// Synchronous on purpose (a few ms, never prompts), so the token store can
// stay synchronous. They don't take g_mutex, which a pending OS prompt holds.
Napi::Value SealingAvailable(const Napi::CallbackInfo& info) {
    return Napi::Boolean::New(info.Env(), ks::sealingAvailable());
}

Napi::Value SealOrOpen(const Napi::CallbackInfo& info, bool seal) {
    Napi::Env env = info.Env();
    if (!info[0].IsBuffer()) throw Napi::TypeError::New(env, "expected a Buffer");
    auto buf = info[0].As<Napi::Buffer<uint8_t>>();
    Bytes input(buf.Data(), buf.Data() + buf.Length());
    try {
        return toBuffer(env, seal ? ks::sealData(input) : ks::openData(input));
    } catch (const ks::Error& e) {
        Napi::Error err = Napi::Error::New(env, e.what());
        err.Set("code", e.codeName());
        throw err;
    }
}

Napi::Value SealData(const Napi::CallbackInfo& info) { return SealOrOpen(info, true); }
Napi::Value OpenData(const Napi::CallbackInfo& info) { return SealOrOpen(info, false); }

// Test hook, see KeyStore::privateKeyExportable.
Napi::Value ProbeExportable(const Napi::CallbackInfo& info) {
    std::string keyId = requireKeyId(info[0]);
    auto result = std::make_shared<bool>(false);
    return queue(
        info.Env(), [keyId, result] { *result = store().privateKeyExportable(keyId); },
        [result](Napi::Env env) -> Napi::Value { return Napi::Boolean::New(env, *result); });
}


// ── RFID card readers (rfid-uplb-binding-plan.html) ──
//
// The raw card UID never reaches JS: it is hashed with the server's salt on
// the worker thread and wiped there. JS gets the digest, a 4-character hint
// derived from the digest, and the reader's name.

// KUKUX_RFID_FAKE_UID=<hex>: a simulated reader that taps that UID, for
// development without hardware. Like KUKUX_KEYSTORE_BACKEND, never set in
// packaged builds.
std::optional<rfid::Bytes> fakeUidFromEnv() {
    const char* value = std::getenv("KUKUX_RFID_FAKE_UID");
    if (!value || !*value) return std::nullopt;
    std::string hex(value);
    if (hex.size() % 2 != 0 || hex.size() > 20) return std::nullopt;
    rfid::Bytes uid;
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        uid.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return uid;
}

const char* transportName(rfid::Transport t) { return t == rfid::Transport::Pcsc ? "pcsc" : "hid_wedge"; }

rfid::Bytes requireBuffer(const Napi::Value& value, const char* name, size_t min, size_t max) {
    if (!value.IsBuffer()) throw Napi::TypeError::New(value.Env(), std::string(name) + " must be a Buffer");
    auto buf = value.As<Napi::Buffer<uint8_t>>();
    if (buf.Length() < min || buf.Length() > max) {
        throw Napi::TypeError::New(value.Env(), std::string(name) + " must be " + std::to_string(min) + " to " +
                                                    std::to_string(max) + " bytes");
    }
    return rfid::Bytes(buf.Data(), buf.Data() + buf.Length());
}

// "vid:pid" ids of keyboard-type readers the user set up. Absent: none.
std::vector<std::string> requireWedgeDevices(const Napi::Value& value) {
    std::vector<std::string> out;
    if (value.IsUndefined() || value.IsNull()) return out;
    if (!value.IsArray()) throw Napi::TypeError::New(value.Env(), "wedgeDevices must be an array");
    auto list = value.As<Napi::Array>();
    if (list.Length() > 8) throw Napi::TypeError::New(value.Env(), "at most 8 wedgeDevices");
    for (uint32_t i = 0; i < list.Length(); i++) {
        Napi::Value item = list.Get(i);
        uint16_t vid = 0, pid = 0;
        if (!item.IsString() || !rfid::parseVidPid(item.As<Napi::String>().Utf8Value(), vid, pid)) {
            throw Napi::TypeError::New(value.Env(), "wedgeDevices entries must look like \"ffff:0035\"");
        }
        out.push_back(item.As<Napi::String>().Utf8Value());
    }
    return out;
}

Napi::Object readerToJs(Napi::Env env, const rfid::Reader& r) {
    Napi::Object o = Napi::Object::New(env);
    o.Set("id", r.id);
    o.Set("name", r.name);
    o.Set("transport", transportName(r.transport));
    return o;
}

// rfidListReaders({ wedgeDevices? }) → Promise<{ id, name, transport }[]>
Napi::Value RfidListReaders(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    std::vector<std::string> wedge;
    if (info.Length() > 0 && info[0].IsObject()) wedge = requireWedgeDevices(info[0].As<Napi::Object>().Get("wedgeDevices"));
    auto result = std::make_shared<std::vector<rfid::Reader>>();
    // Listing doesn't wait, so it doesn't queue behind a tap (no g_rfidMutex).
    auto* worker = new Worker(
        env,
        [wedge, result] {
            if (auto uid = fakeUidFromEnv()) {
                *result = rfid::makeFakeBackend(*uid)->list();
                return;
            }
            *result = rfid::makePcscBackend()->list();
            for (auto& r : rfid::listHidReaders(wedge)) result->push_back(r);
        },
        [result](Napi::Env env) -> Napi::Value {
            Napi::Array out = Napi::Array::New(env, result->size());
            for (size_t i = 0; i < result->size(); i++) out.Set(i, readerToJs(env, (*result)[i]));
            return out;
        },
        /*keyLock=*/false);
    Napi::Promise promise = worker->promise();
    worker->Queue();
    return promise;
}

struct TapResult {
    std::string digest;
    rfid::Reader reader;
    rfid::CardType type = rfid::CardType::Unknown;
    bool randomUid = false;
};

// rfidWaitForTap({ salt: Buffer, timeoutMs, wedgeDevices? })
//   → Promise<{ digest, hint, reader, transport, cardType, randomUid } | null>
// null: timed out or cancelled (rfidCancel). E_READER: a reader problem.
Napi::Value RfidWaitForTap(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!info[0].IsObject()) throw Napi::TypeError::New(env, "rfidWaitForTap expects an options object");
    Napi::Object o = info[0].As<Napi::Object>();
    auto salt = std::make_shared<rfid::Bytes>(requireBuffer(o.Get("salt"), "salt", 16, 64));
    if (!o.Get("timeoutMs").IsNumber()) throw Napi::TypeError::New(env, "timeoutMs must be a number");
    const auto timeout = rfid::Millis(std::clamp<int64_t>(o.Get("timeoutMs").As<Napi::Number>().Int64Value(), 1000, 300000));
    auto wedge = requireWedgeDevices(o.Get("wedgeDevices"));
    auto result = std::make_shared<std::optional<TapResult>>();

    return queueRfid(
        env,
        [salt, timeout, wedge, result] {
            g_rfidCancel.reset();
            std::vector<std::unique_ptr<rfid::ReaderBackend>> backends;
            if (auto uid = fakeUidFromEnv()) {
                backends.push_back(rfid::makeFakeBackend(*uid));
            } else {
                backends.push_back(rfid::makePcscBackend());
                backends.push_back(rfid::makeHidWedgeBackend(wedge));
            }
            std::vector<rfid::ReaderBackend*> raw;
            for (auto& b : backends) raw.push_back(b.get());

            auto tap = rfid::waitForTap(raw, timeout, g_rfidCancel);
            if (!tap) return;
            struct Wipe {
                rfid::Bytes& uid;
                ~Wipe() { ks::secureZero(uid); }  // the raw UID ends here
            } wipe{tap->uid};
            TapResult r;
            r.digest = rfid::cardDigest(*salt, tap->uid);
            r.reader = tap->reader;
            r.type = tap->type;
            r.randomUid = tap->randomUid;
            *result = std::move(r);
        },
        [result](Napi::Env env) -> Napi::Value {
            if (!*result) return env.Null();
            const TapResult& r = **result;
            std::string hint = r.digest.substr(0, 4);
            std::transform(hint.begin(), hint.end(), hint.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
            Napi::Object out = Napi::Object::New(env);
            out.Set("digest", r.digest);
            out.Set("hint", hint);
            out.Set("reader", r.reader.name);
            out.Set("transport", transportName(r.reader.transport));
            out.Set("cardType", rfid::cardTypeName(r.type));
            out.Set("randomUid", r.randomUid);
            return out;
        });
}

// Ends a pending rfidWaitForTap / rfidIdentifyHidReader, which resolves null.
Napi::Value RfidCancel(const Napi::CallbackInfo& info) {
    g_rfidCancel.cancel();
    return info.Env().Undefined();
}

// rfidIdentifyHidReader({ timeoutMs }) → Promise<{ id, name, transport } | null>
// Set-up of a keyboard-type reader: the device that types a card number.
Napi::Value RfidIdentifyHidReader(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    int64_t ms = 30000;
    if (info.Length() > 0 && info[0].IsObject() && info[0].As<Napi::Object>().Get("timeoutMs").IsNumber()) {
        ms = info[0].As<Napi::Object>().Get("timeoutMs").As<Napi::Number>().Int64Value();
    }
    const auto timeout = rfid::Millis(std::clamp<int64_t>(ms, 1000, 120000));
    auto result = std::make_shared<std::optional<rfid::Reader>>();
    return queueRfid(
        env,
        [timeout, result] {
            g_rfidCancel.reset();
            *result = rfid::identifyHidReader(timeout, g_rfidCancel);
        },
        [result](Napi::Env env) -> Napi::Value {
            if (!*result) return env.Null();
            return readerToJs(env, **result);
        });
}

// rfidListKeyboards() → Promise<Array<{ id, name, transport: 'hid_wedge' }>>
// Every USB keyboard-class device plugged in; the agent picks the card readers.
Napi::Value RfidListKeyboards(const Napi::CallbackInfo& info) {
    auto result = std::make_shared<std::vector<rfid::Reader>>();
    auto* worker = new Worker(
        info.Env(), [result] { *result = rfid::listHidKeyboards(); },
        [result](Napi::Env env) -> Napi::Value {
            Napi::Array out = Napi::Array::New(env, result->size());
            for (size_t i = 0; i < result->size(); ++i) out.Set(static_cast<uint32_t>(i), readerToJs(env, (*result)[i]));
            return out;
        },
        /*keyLock=*/false);
    Napi::Promise promise = worker->promise();
    worker->Queue();
    return promise;
}

const char* inputAccessName(rfid::InputAccess a) {
    switch (a) {
        case rfid::InputAccess::NotNeeded: return "not_needed";
        case rfid::InputAccess::Granted: return "granted";
        case rfid::InputAccess::Denied: return "denied";
        default: return "unknown";
    }
}

// rfidInputMonitoring() → "not_needed" | "granted" | "denied" | "unknown"
// The macOS permission a keyboard-type reader needs. A cheap check, made
// once a second while the set-up waits for the user to allow it.
Napi::Value RfidInputMonitoring(const Napi::CallbackInfo& info) {
    return Napi::String::New(info.Env(), inputAccessName(rfid::inputMonitoringAccess()));
}

// rfidRequestInputMonitoring() → Promise<state>: shows the system prompt
// while the answer is unknown. Off the main thread, and not behind a card
// wait (no g_rfidMutex).
Napi::Value RfidRequestInputMonitoring(const Napi::CallbackInfo& info) {
    auto state = std::make_shared<rfid::InputAccess>(rfid::InputAccess::Unknown);
    auto* worker = new Worker(
        info.Env(),
        [state] {
            rfid::requestInputMonitoring();
            *state = rfid::inputMonitoringAccess();
        },
        [state](Napi::Env env) -> Napi::Value { return Napi::String::New(env, inputAccessName(*state)); },
        /*keyLock=*/false);
    Napi::Promise promise = worker->promise();
    worker->Queue();
    return promise;
}

// Test hooks: the pure functions behind the digest and ATR classification.
Napi::Value RfidCardDigestForTest(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    rfid::Bytes salt = requireBuffer(info[0], "salt", 0, 1024);
    rfid::Bytes uid = requireBuffer(info[1], "uid", 0, 1024);
    try {
        return Napi::String::New(env, rfid::cardDigest(salt, uid));
    } catch (const rfid::RfidError& e) {
        Napi::Error err = Napi::Error::New(env, e.what());
        err.Set("code", "E_READER");
        throw err;
    }
}

Napi::Value RfidClassifyAtrForTest(const Napi::CallbackInfo& info) {
    return Napi::String::New(info.Env(), rfid::cardTypeName(rfid::classifyAtr(requireBuffer(info[0], "atr", 0, 64))));
}

// keys: [[char, msSinceStart], ...] → the bursts KeyBurst completes, with `maxGapMs`.
Napi::Value RfidKeyBurstForTest(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!info[0].IsArray() || !info[1].IsNumber()) throw Napi::TypeError::New(env, "expected (keys, maxGapMs)");
    rfid::KeyBurst burst(rfid::Millis(info[1].As<Napi::Number>().Int64Value()));
    auto keys = info[0].As<Napi::Array>();
    Napi::Array out = Napi::Array::New(env);
    const auto start = std::chrono::steady_clock::time_point{};
    for (uint32_t i = 0; i < keys.Length(); i++) {
        auto pair = keys.Get(i).As<Napi::Array>();
        std::string c = pair.Get(uint32_t(0)).As<Napi::String>().Utf8Value();
        auto at = start + rfid::Millis(pair.Get(uint32_t(1)).As<Napi::Number>().Int64Value());
        if (auto done = burst.key(c.empty() ? '\0' : c[0], at)) out.Set(out.Length(), *done);
    }
    return out;
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("capabilities", Napi::Function::New(env, Capabilities));
    exports.Set("createKey", Napi::Function::New(env, CreateKey));
    exports.Set("findKey", Napi::Function::New(env, FindKey));
    exports.Set("sign", Napi::Function::New(env, Sign));
    exports.Set("attest", Napi::Function::New(env, Attest));
    exports.Set("deleteKey", Napi::Function::New(env, DeleteKey));
    exports.Set("inspectPkcs12", Napi::Function::New(env, InspectPkcs12));
    exports.Set("importPkcs12", Napi::Function::New(env, ImportPkcs12));
    exports.Set("verifyCertificatePassword", Napi::Function::New(env, VerifyCertificatePassword));
    exports.Set("deviceInfo", Napi::Function::New(env, DeviceInfo));
    exports.Set("configure", Napi::Function::New(env, Configure));
    exports.Set("sealingAvailable", Napi::Function::New(env, SealingAvailable));
    exports.Set("sealData", Napi::Function::New(env, SealData));
    exports.Set("openData", Napi::Function::New(env, OpenData));
    exports.Set("_probeExportable", Napi::Function::New(env, ProbeExportable));
    exports.Set("rfidListReaders", Napi::Function::New(env, RfidListReaders));
    exports.Set("rfidWaitForTap", Napi::Function::New(env, RfidWaitForTap));
    exports.Set("rfidCancel", Napi::Function::New(env, RfidCancel));
    exports.Set("rfidIdentifyHidReader", Napi::Function::New(env, RfidIdentifyHidReader));
    exports.Set("rfidListKeyboards", Napi::Function::New(env, RfidListKeyboards));
    exports.Set("rfidInputMonitoring", Napi::Function::New(env, RfidInputMonitoring));
    exports.Set("rfidRequestInputMonitoring", Napi::Function::New(env, RfidRequestInputMonitoring));
    exports.Set("_rfidCardDigest", Napi::Function::New(env, RfidCardDigestForTest));
    exports.Set("_rfidClassifyAtr", Napi::Function::New(env, RfidClassifyAtrForTest));
    exports.Set("_rfidKeyBurst", Napi::Function::New(env, RfidKeyBurstForTest));
    return exports;
}

}  // namespace

NODE_API_MODULE(keystore, Init)
