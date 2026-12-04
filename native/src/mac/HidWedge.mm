// Keyboard-type RFID readers on macOS (rfid-uplb-binding-plan.html, "Keyboard readers").
//
// A keyboard wedge types the card number and Enter. We read it as HID input
// from allow-listed devices only, through IOHIDManager on a thread with its
// own run loop. While a tap is awaited the device is seized
// (kIOHIDOptionsTypeSeizeDevice), so its digits reach no other app. Reading
// keyboards needs the user's Input Monitoring permission.
#import <Foundation/Foundation.h>
#import <IOKit/hid/IOHIDKeys.h>
#import <IOKit/hid/IOHIDManager.h>
#import <IOKit/hid/IOHIDUsageTables.h>
#import <IOKit/hidsystem/IOHIDLib.h>

#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

#include "rfid.h"

namespace rfid {
namespace {

using Clock = std::chrono::steady_clock;

constexpr int kIgnore = -1;

// HID keyboard usage → '0'-'9', 'A'-'F', '\n' (Enter), 0 (another key) or
// kIgnore (modifiers such as the Shift a reader holds for hex letters).
int charFor(uint32_t usage) {
    if (usage >= kHIDUsage_Keyboard1 && usage <= kHIDUsage_Keyboard9) return '1' + int(usage - kHIDUsage_Keyboard1);
    if (usage == kHIDUsage_Keyboard0) return '0';
    if (usage >= kHIDUsage_Keypad1 && usage <= kHIDUsage_Keypad9) return '1' + int(usage - kHIDUsage_Keypad1);
    if (usage == kHIDUsage_Keypad0) return '0';
    if (usage >= kHIDUsage_KeyboardA && usage <= kHIDUsage_KeyboardF) return 'A' + int(usage - kHIDUsage_KeyboardA);
    if (usage == kHIDUsage_KeyboardReturnOrEnter || usage == kHIDUsage_KeypadEnter) return '\n';
    if (usage < kHIDUsage_KeyboardA || usage >= kHIDUsage_KeyboardLeftControl) return kIgnore;
    return 0;
}

int intProperty(IOHIDDeviceRef device, CFStringRef key) {
    CFTypeRef value = IOHIDDeviceGetProperty(device, key);
    int out = 0;
    if (value && CFGetTypeID(value) == CFNumberGetTypeID()) CFNumberGetValue((CFNumberRef)value, kCFNumberIntType, &out);
    return out;
}

std::string stringProperty(IOHIDDeviceRef device, CFStringRef key) {
    CFTypeRef value = IOHIDDeviceGetProperty(device, key);
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return "";
    char buf[256];
    if (!CFStringGetCString((CFStringRef)value, buf, sizeof buf, kCFStringEncodingUTF8)) return "";
    return buf;
}

std::string inputMonitoringProblem() {
    switch (IOHIDCheckAccess(kIOHIDRequestTypeListenEvent)) {
        case kIOHIDAccessTypeGranted: return "";
        case kIOHIDAccessTypeUnknown:
            if (IOHIDRequestAccess(kIOHIDRequestTypeListenEvent)) return "";
            [[fallthrough]];
        default:
            return "To use a keyboard-type card reader, allow Kukux Sign Agent in System Settings → Privacy & Security → "
                   "Input Monitoring, then try again.";
    }
}

struct Burst {
    Reader reader;
    std::string chars;
};

// Listens to matching HID keyboards and collects completed bursts.
class HidListener {
public:
    // `match` empty: every keyboard (identify mode). `seize`: take the devices over.
    HidListener(std::vector<std::pair<uint16_t, uint16_t>> match, bool seize, Millis maxGap)
        : match_(std::move(match)), seize_(seize), maxGap_(maxGap) {
        problem_ = inputMonitoringProblem();
        if (!problem_.empty()) return;
        thread_ = std::thread([this] { run(); });
        std::unique_lock<std::mutex> lock(m_);
        cv_.wait(lock, [this] { return started_; });
    }

    ~HidListener() {
        stop_.store(true);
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
        @autoreleasepool {
            IOHIDManagerRef manager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
            NSMutableArray* criteria = [NSMutableArray array];
            if (match_.empty()) {
                [criteria addObject:@{
                    @kIOHIDDeviceUsagePageKey: @(kHIDPage_GenericDesktop),
                    @kIOHIDDeviceUsageKey: @(kHIDUsage_GD_Keyboard),
                }];
            } else {
                for (auto& [vid, pid] : match_) [criteria addObject:@{@kIOHIDVendorIDKey: @(vid), @kIOHIDProductIDKey: @(pid)}];
            }
            IOHIDManagerSetDeviceMatchingMultiple(manager, (__bridge CFArrayRef)criteria);
            IOHIDManagerRegisterDeviceMatchingCallback(manager, &HidListener::attached, this);
            IOHIDManagerRegisterDeviceRemovalCallback(manager, &HidListener::removed, this);
            IOHIDManagerRegisterInputValueCallback(manager, &HidListener::value, this);
            IOHIDManagerScheduleWithRunLoop(manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
            IOHIDManagerOpen(manager, seize_ ? kIOHIDOptionsTypeSeizeDevice : kIOHIDOptionsTypeNone);
            {
                std::lock_guard<std::mutex> lock(m_);
                started_ = true;
            }
            cv_.notify_all();
            while (!stop_.load()) CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
            IOHIDManagerUnscheduleFromRunLoop(manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
            IOHIDManagerClose(manager, kIOHIDOptionsTypeNone);
            CFRelease(manager);
        }
    }

    static void attached(void* ctx, IOReturn, void*, IOHIDDeviceRef device) {
        auto* self = static_cast<HidListener*>(ctx);
        const auto vid = static_cast<uint16_t>(intProperty(device, CFSTR(kIOHIDVendorIDKey)));
        const auto pid = static_cast<uint16_t>(intProperty(device, CFSTR(kIOHIDProductIDKey)));
        Reader r;
        r.id = formatVidPid(vid, pid);
        r.name = stringProperty(device, CFSTR(kIOHIDProductKey));
        if (r.name.empty()) r.name = "Keyboard-type reader (" + r.id + ")";
        r.transport = Transport::HidWedge;
        std::lock_guard<std::mutex> lock(self->m_);
        self->devices_[device] = r;
        self->bursts_.emplace(device, KeyBurst(self->maxGap_));
    }

    static void removed(void* ctx, IOReturn, void*, IOHIDDeviceRef device) {
        auto* self = static_cast<HidListener*>(ctx);
        std::lock_guard<std::mutex> lock(self->m_);
        self->devices_.erase(device);
        self->bursts_.erase(device);
    }

    static void value(void* ctx, IOReturn, void*, IOHIDValueRef value) {
        auto* self = static_cast<HidListener*>(ctx);
        IOHIDElementRef element = IOHIDValueGetElement(value);
        if (IOHIDElementGetUsagePage(element) != kHIDPage_KeyboardOrKeypad) return;
        if (IOHIDValueGetIntegerValue(value) == 0) return;  // key up
        const int c = charFor(IOHIDElementGetUsage(element));
        if (c == kIgnore) return;
        IOHIDDeviceRef device = IOHIDElementGetDevice(element);

        std::lock_guard<std::mutex> lock(self->m_);
        auto burst = self->bursts_.find(device);
        auto reader = self->devices_.find(device);
        if (burst == self->bursts_.end() || reader == self->devices_.end()) return;
        if (auto chars = burst->second.key(static_cast<char>(c), Clock::now())) {
            self->done_.push_back({reader->second, std::move(*chars)});
            self->cv_.notify_all();
        }
    }

    std::vector<std::pair<uint16_t, uint16_t>> match_;
    bool seize_;
    Millis maxGap_;
    std::string problem_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::mutex m_;
    std::condition_variable cv_;
    bool started_ = false;
    std::map<IOHIDDeviceRef, Reader> devices_;
    std::map<IOHIDDeviceRef, KeyBurst> bursts_;
    std::deque<Burst> done_;
};

Tap tapFrom(Burst b) {
    Tap t;
    t.reader = std::move(b.reader);
    t.type = CardType::Unknown;
    t.uid.assign(b.chars.begin(), b.chars.end());
    return t;
}

class MacHidWedge final : public ReaderBackend {
public:
    explicit MacHidWedge(std::vector<std::pair<uint16_t, uint16_t>> allowed)
        : listener_(std::move(allowed), /*seize=*/true, Millis(500)) {}

    std::vector<Reader> list() override { return listener_.problem().empty() ? listener_.readers() : std::vector<Reader>{}; }

    void arm() override { listener_.clear(); }

    std::optional<Tap> poll(Millis slice) override {
        if (!listener_.problem().empty()) {
            RfidError err(listener_.problem());
            err.backendUnavailable = true;
            throw err;
        }
        if (auto burst = listener_.next(slice)) return tapFrom(std::move(*burst));
        return std::nullopt;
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

std::vector<std::pair<uint16_t, uint16_t>> parseAllowed(const std::vector<std::string>& allowed) {
    std::vector<std::pair<uint16_t, uint16_t>> ids;
    for (auto& id : allowed) {
        uint16_t vid = 0, pid = 0;
        if (parseVidPid(id, vid, pid)) ids.emplace_back(vid, pid);
    }
    return ids;
}

}  // namespace

std::unique_ptr<ReaderBackend> makeHidWedgeBackend(const std::vector<std::string>& allowed) {
    auto ids = parseAllowed(allowed);
    if (ids.empty()) return std::make_unique<NoHidWedge>();
    return std::make_unique<MacHidWedge>(std::move(ids));
}

// Enumerates without opening any device, so it needs no Input Monitoring permission.
std::vector<Reader> listHidReaders(const std::vector<std::string>& allowed) {
    const auto ids = parseAllowed(allowed);
    if (ids.empty()) return {};
    std::vector<Reader> out;
    @autoreleasepool {
        IOHIDManagerRef manager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        NSMutableArray* criteria = [NSMutableArray array];
        for (auto& [vid, pid] : ids) [criteria addObject:@{@kIOHIDVendorIDKey: @(vid), @kIOHIDProductIDKey: @(pid)}];
        IOHIDManagerSetDeviceMatchingMultiple(manager, (__bridge CFArrayRef)criteria);
        CFSetRef devices = IOHIDManagerCopyDevices(manager);
        if (devices) {
            const CFIndex count = CFSetGetCount(devices);
            std::vector<const void*> refs(static_cast<size_t>(count));
            CFSetGetValues(devices, refs.data());
            for (const void* ref : refs) {
                auto device = static_cast<IOHIDDeviceRef>(const_cast<void*>(ref));
                Reader r;
                r.id = formatVidPid(static_cast<uint16_t>(intProperty(device, CFSTR(kIOHIDVendorIDKey))),
                                    static_cast<uint16_t>(intProperty(device, CFSTR(kIOHIDProductIDKey))));
                r.name = stringProperty(device, CFSTR(kIOHIDProductKey));
                if (r.name.empty()) r.name = "Keyboard-type reader (" + r.id + ")";
                r.transport = Transport::HidWedge;
                bool seen = false;
                for (auto& o : out) seen = seen || o.id == r.id;
                if (!seen) out.push_back(r);
            }
            CFRelease(devices);
        }
        CFRelease(manager);
    }
    return out;
}

std::vector<Reader> listHidKeyboards() {
    std::vector<Reader> out;
    @autoreleasepool {
        IOHIDManagerRef manager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        NSDictionary* keyboards = @{@kIOHIDDeviceUsagePageKey: @(kHIDPage_GenericDesktop), @kIOHIDDeviceUsageKey: @(kHIDUsage_GD_Keyboard)};
        IOHIDManagerSetDeviceMatching(manager, (__bridge CFDictionaryRef)keyboards);
        CFSetRef devices = IOHIDManagerCopyDevices(manager);
        if (devices) {
            const CFIndex count = CFSetGetCount(devices);
            std::vector<const void*> refs(static_cast<size_t>(count));
            CFSetGetValues(devices, refs.data());
            for (const void* ref : refs) {
                auto device = static_cast<IOHIDDeviceRef>(const_cast<void*>(ref));
                // Card readers are USB devices; the built-in keyboard (SPI) and Bluetooth ones aren't.
                if (stringProperty(device, CFSTR(kIOHIDTransportKey)) != "USB") continue;
                const int vid = intProperty(device, CFSTR(kIOHIDVendorIDKey));
                const int pid = intProperty(device, CFSTR(kIOHIDProductIDKey));
                if (vid == 0 && pid == 0) continue;
                Reader r;
                r.id = formatVidPid(static_cast<uint16_t>(vid), static_cast<uint16_t>(pid));
                r.name = stringProperty(device, CFSTR(kIOHIDProductKey));
                if (r.name.empty()) r.name = "Keyboard-type reader (" + r.id + ")";
                r.transport = Transport::HidWedge;
                bool seen = false;
                for (auto& o : out) seen = seen || o.id == r.id;
                if (!seen) out.push_back(r);
            }
            CFRelease(devices);
        }
        CFRelease(manager);
    }
    return out;
}

InputAccess inputMonitoringAccess() {
    switch (IOHIDCheckAccess(kIOHIDRequestTypeListenEvent)) {
        case kIOHIDAccessTypeGranted: return InputAccess::Granted;
        case kIOHIDAccessTypeDenied: return InputAccess::Denied;
        default: return InputAccess::Unknown;
    }
}

bool requestInputMonitoring() {
    // Returns at once; the prompt stays up until the user answers it.
    return IOHIDRequestAccess(kIOHIDRequestTypeListenEvent);
}

std::optional<Reader> identifyHidReader(Millis timeout, const Cancel& cancel) {
    // No device is seized: the user's own keyboard keeps working. Faster than
    // 50 ms per key, all the way to Enter, is a machine, not a person.
    HidListener listener({}, /*seize=*/false, Millis(50));
    if (!listener.problem().empty()) throw RfidError(listener.problem());
    const auto deadline = Clock::now() + timeout;
    while (!cancel.requested() && Clock::now() < deadline) {
        if (auto burst = listener.next(Millis(100))) return burst->reader;
    }
    return std::nullopt;
}

}  // namespace rfid
