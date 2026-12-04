// Keyboard-type RFID readers on Windows (rfid-uplb-binding-plan.html, "Keyboard readers").
//
// Raw Input on a message-only window, on a thread with its own message loop.
// Raw Input tells keyboards apart by hDevice, which WM_CHAR can't, so only
// allow-listed readers count. Input injected with SendInput has no device and
// is ignored. Raw Input can't hold keystrokes back: the digits also reach the
// focused window, which during a tap is the agent's own prompt.
//
// Raw Input registration is per process and per device class, so only one
// listener exists at a time (addon.cc serialises RFID calls).
#include <windows.h>
#include <hidsdi.h>

#include <condition_variable>
#include <cwchar>
#include <cwctype>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

#include "rfid.h"

namespace rfid {
namespace {

using Clock = std::chrono::steady_clock;
using VidPids = std::vector<std::pair<uint16_t, uint16_t>>;

constexpr int kIgnore = -1;
constexpr wchar_t kWindowClass[] = L"KukuxSignAgentRfidWedge";

// Virtual key → '0'-'9', 'A'-'F', '\n' (Enter), 0 (another key) or kIgnore
// (modifiers such as the Shift a reader holds for hex letters).
int charFor(USHORT vk) {
    if (vk >= '0' && vk <= '9') return vk;
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return '0' + (vk - VK_NUMPAD0);
    if (vk >= 'A' && vk <= 'F') return vk;
    if (vk == VK_RETURN) return '\n';
    switch (vk) {
        case 0:
        case 0xFF:  // fake keys from some keyboards
        case VK_SHIFT:
        case VK_LSHIFT:
        case VK_RSHIFT:
        case VK_CONTROL:
        case VK_LCONTROL:
        case VK_RCONTROL:
        case VK_MENU:
        case VK_LMENU:
        case VK_RMENU:
        case VK_CAPITAL:
        case VK_NUMLOCK:
            return kIgnore;
        default:
            return 0;
    }
}

// \\?\HID#VID_FFFF&PID_0035&MI_00#... → ffff, 0035
bool vidPidFromPath(const std::wstring& path, uint16_t& vid, uint16_t& pid) {
    std::wstring up;
    up.reserve(path.size());
    for (wchar_t c : path) up.push_back(static_cast<wchar_t>(std::towupper(c)));
    auto hex4 = [&](const wchar_t* tag, uint16_t& out) {
        const size_t at = up.find(tag);
        if (at == std::wstring::npos || at + 8 > up.size()) return false;
        unsigned v = 0;
        for (size_t i = at + 4; i < at + 8; ++i) {
            const wchar_t c = up[i];
            unsigned d;
            if (c >= L'0' && c <= L'9') d = static_cast<unsigned>(c - L'0');
            else if (c >= L'A' && c <= L'F') d = static_cast<unsigned>(c - L'A' + 10);
            else return false;
            v = (v << 4) | d;
        }
        out = static_cast<uint16_t>(v);
        return true;
    };
    return hex4(L"VID_", vid) && hex4(L"PID_", pid);
}

std::wstring devicePath(HANDLE device) {
    UINT chars = 0;
    if (GetRawInputDeviceInfoW(device, RIDI_DEVICENAME, nullptr, &chars) != 0 || chars == 0) return L"";
    std::wstring path(chars, L'\0');
    if (GetRawInputDeviceInfoW(device, RIDI_DEVICENAME, path.data(), &chars) == static_cast<UINT>(-1)) return L"";
    path.resize(wcsnlen(path.c_str(), path.size()));
    return path;
}

std::string productName(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return "";
    wchar_t buf[127] = {};
    const BOOL ok = HidD_GetProductString(file, buf, sizeof buf);
    CloseHandle(file);
    if (!ok || buf[0] == L'\0') return "";
    const int len = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return "";
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buf, -1, out.data(), len, nullptr, nullptr);
    out.resize(static_cast<size_t>(len - 1));
    return out;
}

// The reader for a raw input keyboard, if it matches (`match` empty: any USB keyboard).
std::optional<Reader> readerFor(HANDLE device, const VidPids& match) {
    RID_DEVICE_INFO info{};
    info.cbSize = sizeof info;
    UINT size = sizeof info;
    if (GetRawInputDeviceInfoW(device, RIDI_DEVICEINFO, &info, &size) == static_cast<UINT>(-1)) return std::nullopt;
    if (info.dwType != RIM_TYPEKEYBOARD) return std::nullopt;
    const std::wstring path = devicePath(device);
    uint16_t vid = 0, pid = 0;
    if (path.empty() || !vidPidFromPath(path, vid, pid)) return std::nullopt;
    if (!match.empty()) {
        bool allowed = false;
        for (auto& [v, p] : match) allowed = allowed || (v == vid && p == pid);
        if (!allowed) return std::nullopt;
    }
    Reader r;
    r.id = formatVidPid(vid, pid);
    r.name = productName(path);
    if (r.name.empty()) r.name = "Keyboard-type reader (" + r.id + ")";
    r.transport = Transport::HidWedge;
    return r;
}

std::vector<HANDLE> attachedKeyboards() {
    UINT count = 0;
    if (GetRawInputDeviceList(nullptr, &count, sizeof(RAWINPUTDEVICELIST)) == static_cast<UINT>(-1) || count == 0) return {};
    std::vector<RAWINPUTDEVICELIST> list(count);
    const UINT got = GetRawInputDeviceList(list.data(), &count, sizeof(RAWINPUTDEVICELIST));
    if (got == static_cast<UINT>(-1)) return {};
    std::vector<HANDLE> out;
    for (UINT i = 0; i < got; ++i)
        if (list[i].dwType == RIM_TYPEKEYBOARD) out.push_back(list[i].hDevice);
    return out;
}

VidPids parseAllowed(const std::vector<std::string>& allowed) {
    VidPids ids;
    for (auto& id : allowed) {
        uint16_t vid = 0, pid = 0;
        if (parseVidPid(id, vid, pid)) ids.emplace_back(vid, pid);
    }
    return ids;
}

struct Burst {
    Reader reader;
    std::string chars;
};

class HidListener {
public:
    HidListener(VidPids match, Millis maxGap) : match_(std::move(match)), maxGap_(maxGap) {
        thread_ = std::thread([this] { run(); });
        std::unique_lock<std::mutex> lock(m_);
        cv_.wait(lock, [this] { return started_; });
    }

    ~HidListener() {
        HWND hwnd = nullptr;
        {
            std::lock_guard<std::mutex> lock(m_);
            hwnd = hwnd_;
        }
        if (hwnd) PostMessageW(hwnd, WM_CLOSE, 0, 0);
        if (thread_.joinable()) thread_.join();
    }

    HidListener(const HidListener&) = delete;
    HidListener& operator=(const HidListener&) = delete;

    const std::string& problem() const { return problem_; }

    std::vector<Reader> readers() {
        std::lock_guard<std::mutex> lock(m_);
        std::vector<Reader> out;
        for (auto& [device, reader] : devices_) {
            bool seen = false;
            for (auto& r : out) seen = seen || r.id == reader.id;
            if (!seen) out.push_back(reader);
        }
        return out;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(m_);
        done_.clear();
        for (auto& [device, burst] : bursts_) burst.clear();
    }

    std::optional<Burst> next(Millis wait) {
        std::unique_lock<std::mutex> lock(m_);
        if (!cv_.wait_for(lock, wait, [this] { return !done_.empty(); })) return std::nullopt;
        Burst b = std::move(done_.front());
        done_.pop_front();
        return b;
    }

private:
    void run() {
        HWND hwnd = start();
        {
            std::lock_guard<std::mutex> lock(m_);
            hwnd_ = hwnd;
            started_ = true;
        }
        cv_.notify_all();
        if (!hwnd) return;

        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) DispatchMessageW(&msg);

        RAWINPUTDEVICE off{};
        off.usUsagePage = 0x01;
        off.usUsage = 0x06;
        off.dwFlags = RIDEV_REMOVE;
        off.hwndTarget = nullptr;
        RegisterRawInputDevices(&off, 1, sizeof off);
    }

    // Creates the window and registers for keyboard input; nullptr and problem_ on failure.
    HWND start() {
        HINSTANCE instance = GetModuleHandleW(nullptr);
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = &HidListener::proc;
        wc.hInstance = instance;
        wc.lpszClassName = kWindowClass;
        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
            problem_ = "Could not listen to keyboard-type readers (RegisterClassEx failed).";
            return nullptr;
        }
        HWND hwnd = CreateWindowExW(0, kWindowClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, instance, this);
        if (!hwnd) {
            problem_ = "Could not listen to keyboard-type readers (CreateWindowEx failed).";
            return nullptr;
        }
        // Generic desktop / keyboard. INPUTSINK: also while the agent is not focused.
        RAWINPUTDEVICE rid{};
        rid.usUsagePage = 0x01;
        rid.usUsage = 0x06;
        rid.dwFlags = RIDEV_INPUTSINK | RIDEV_DEVNOTIFY;
        rid.hwndTarget = hwnd;
        if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) {
            problem_ = "Could not listen to keyboard-type readers (RegisterRawInputDevices failed).";
            DestroyWindow(hwnd);
            return nullptr;
        }
        for (HANDLE device : attachedKeyboards()) add(device);
        return hwnd;
    }

    static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        if (msg == WM_NCCREATE) {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
        }
        auto* self = reinterpret_cast<HidListener*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        switch (msg) {
            case WM_INPUT:
                if (self) self->onInput(reinterpret_cast<HRAWINPUT>(lParam));
                break;  // DefWindowProc still has to clean up after WM_INPUT
            case WM_INPUT_DEVICE_CHANGE:
                if (self) {
                    if (wParam == GIDC_ARRIVAL) self->add(reinterpret_cast<HANDLE>(lParam));
                    else self->remove(reinterpret_cast<HANDLE>(lParam));
                }
                return 0;
            case WM_DESTROY:
                PostQuitMessage(0);
                return 0;
            default:
                break;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    void add(HANDLE device) {
        auto reader = readerFor(device, match_);
        if (!reader) return;
        std::lock_guard<std::mutex> lock(m_);
        devices_[device] = *reader;
        bursts_.erase(device);
        bursts_.emplace(device, KeyBurst(maxGap_));
    }

    void remove(HANDLE device) {
        std::lock_guard<std::mutex> lock(m_);
        devices_.erase(device);
        bursts_.erase(device);
    }

    void onInput(HRAWINPUT handle) {
        RAWINPUT input{};
        UINT size = sizeof input;
        if (GetRawInputData(handle, RID_INPUT, &input, &size, sizeof(RAWINPUTHEADER)) == static_cast<UINT>(-1)) return;
        if (input.header.dwType != RIM_TYPEKEYBOARD) return;
        if (input.data.keyboard.Flags & RI_KEY_BREAK) return;  // key up
        const int c = charFor(input.data.keyboard.VKey);
        if (c == kIgnore) return;
        // The message's own time, so a busy thread doesn't make typing look slower or faster.
        const auto at = Clock::time_point(std::chrono::milliseconds(static_cast<DWORD>(GetMessageTime())));

        std::lock_guard<std::mutex> lock(m_);
        auto reader = devices_.find(input.header.hDevice);
        auto burst = bursts_.find(input.header.hDevice);
        if (reader == devices_.end() || burst == bursts_.end()) return;
        if (auto chars = burst->second.key(static_cast<char>(c), at)) {
            done_.push_back({reader->second, std::move(*chars)});
            cv_.notify_all();
        }
    }

    VidPids match_;
    Millis maxGap_;
    std::string problem_;
    std::thread thread_;
    std::mutex m_;
    std::condition_variable cv_;
    bool started_ = false;
    HWND hwnd_ = nullptr;
    std::map<HANDLE, Reader> devices_;
    std::map<HANDLE, KeyBurst> bursts_;
    std::deque<Burst> done_;
};

class WinHidWedge final : public ReaderBackend {
public:
    explicit WinHidWedge(VidPids allowed) : listener_(std::move(allowed), Millis(500)) {}

    std::vector<Reader> list() override { return listener_.problem().empty() ? listener_.readers() : std::vector<Reader>{}; }

    void arm() override { listener_.clear(); }

    std::optional<Tap> poll(Millis slice) override {
        if (!listener_.problem().empty()) {
            RfidError err(listener_.problem());
            err.backendUnavailable = true;
            throw err;
        }
        auto burst = listener_.next(slice);
        if (!burst) return std::nullopt;
        Tap t;
        t.reader = std::move(burst->reader);
        t.type = CardType::Unknown;
        t.uid.assign(burst->chars.begin(), burst->chars.end());
        return t;
    }

private:
    HidListener listener_;
};

class NoHidWedge final : public ReaderBackend {
public:
    std::vector<Reader> list() override { return {}; }
    void arm() override {}
    std::optional<Tap> poll(Millis slice) override {
        std::this_thread::sleep_for(slice);
        return std::nullopt;
    }
};

}  // namespace

std::unique_ptr<ReaderBackend> makeHidWedgeBackend(const std::vector<std::string>& allowed) {
    VidPids ids = parseAllowed(allowed);
    if (ids.empty()) return std::make_unique<NoHidWedge>();
    return std::make_unique<WinHidWedge>(std::move(ids));
}

std::vector<Reader> listHidReaders(const std::vector<std::string>& allowed) {
    const VidPids ids = parseAllowed(allowed);
    if (ids.empty()) return {};
    std::vector<Reader> out;
    for (HANDLE device : attachedKeyboards()) {
        auto reader = readerFor(device, ids);
        if (!reader) continue;
        bool seen = false;
        for (auto& r : out) seen = seen || r.id == reader->id;
        if (!seen) out.push_back(*reader);
    }
    return out;
}

std::vector<Reader> listHidKeyboards() {
    std::vector<Reader> out;
    for (HANDLE device : attachedKeyboards()) {
        // No VID/PID in the path (say, the PS/2 or a virtual keyboard): not a USB reader.
        auto reader = readerFor(device, {});
        if (!reader) continue;
        bool seen = false;
        for (auto& r : out) seen = seen || r.id == reader->id;
        if (!seen) out.push_back(*reader);
    }
    return out;
}

// Raw Input needs no permission on Windows.
InputAccess inputMonitoringAccess() { return InputAccess::NotNeeded; }
bool requestInputMonitoring() { return true; }

std::optional<Reader> identifyHidReader(Millis timeout, const Cancel& cancel) {
    // Faster than 50 ms per key, all the way to Enter, is a machine, not a person.
    HidListener listener({}, Millis(50));
    if (!listener.problem().empty()) throw RfidError(listener.problem());
    const auto deadline = Clock::now() + timeout;
    while (!cancel.requested() && Clock::now() < deadline) {
        if (auto burst = listener.next(Millis(100))) return burst->reader;
    }
    return std::nullopt;
}

}  // namespace rfid
