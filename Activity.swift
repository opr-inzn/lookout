import AppKit
@preconcurrency import AVFoundation
import DiskArbitration
import Foundation
import IOKit
import Security

struct Device: Codable, Equatable, Sendable {
    var key: String
    var name: String
    var detail: String

    private static func clean(_ value: Any?) -> String { (value as? String).map(singleLine) ?? "" }

    private static func title(_ vendor: String, _ product: String) -> String {
        if product.isEmpty { return vendor }
        return vendor.isEmpty || product.localizedCaseInsensitiveContains(vendor) ? product : vendor + " " + product
    }

    static func usb(_ p: [String: Any]) -> Device? {
        guard p["Built-In"] as? Bool != true,
              let vendorID = p["idVendor"] as? Int, let productID = p["idProduct"] as? Int else { return nil }
        let id = String(format: "%04x:%04x", vendorID, productID)
        let serial = clean(p["USB Serial Number"] ?? p["kUSBSerialNumberString"])
        let location = p["locationID"] as? Int ?? 0
        let name = title(clean(p["USB Vendor Name"] ?? p["kUSBVendorString"]),
                         clean(p["USB Product Name"] ?? p["kUSBProductString"]))
        let kind = p["bDeviceClass"] as? Int == 9 ? "USB hub" : "USB"
        return Device(key: "usb:\(id):\(serial):\(location)", name: name.isEmpty ? "Unnamed USB device" : name,
                      detail: [kind, id, serial.isEmpty ? "" : "Serial " + serial].filter { !$0.isEmpty }.joined(separator: " · "))
    }

    static func thunderbolt(_ p: [String: Any]) -> Device? {
        // Route 0 is the Mac's own controller.
        guard let route = p["Route String"] as? Int, route != 0 else { return nil }
        let uid = (p["UID"] as? NSNumber)?.uint64Value ?? 0
        let name = title(clean(p["Device Vendor Name"]), clean(p["Device Model Name"]))
        return Device(key: "tb:\(uid):\(route)", name: name.isEmpty ? "Unnamed Thunderbolt device" : name, detail: "Thunderbolt · " + String(uid, radix: 16))
    }

    static func disk(_ d: [String: Any]) -> Device? {
        func value(_ key: CFString) -> Any? { d[key as String] }
        let transport = clean(value(kDADiskDescriptionDeviceProtocolKey))
        // Disk images and synthesized APFS containers aren't hardware.
        guard value(kDADiskDescriptionMediaWholeKey) as? Bool == true,
              !["Disk Image", "Virtual Interface"].contains(transport),
              (value(kDADiskDescriptionMediaContentKey) as? String)?.uppercased() != "EF57347C-0000-11AA-AA11-00306543ECAC",
              value(kDADiskDescriptionDeviceInternalKey) as? Bool != true
                || value(kDADiskDescriptionMediaRemovableKey) as? Bool == true else { return nil }
        let size = (value(kDADiskDescriptionMediaSizeKey) as? NSNumber)?.int64Value ?? 0
        let name = title(clean(value(kDADiskDescriptionDeviceVendorKey)), clean(value(kDADiskDescriptionDeviceModelKey)))
        let path = value(kDADiskDescriptionDevicePathKey) as? String ?? ""
        let unit = (value(kDADiskDescriptionDeviceUnitKey) as? NSNumber)?.intValue ?? 0
        return Device(key: "disk:\(path):\(unit):\(name):\(size)", name: name.isEmpty ? "Unnamed drive" : name,
                      detail: ["Drive", transport, size > 0 ? size.formatted(.byteCount(style: .file)) : ""]
                        .filter { !$0.isEmpty }.joined(separator: " · "))
    }
}

struct Activity: Codable, Equatable, Identifiable, Sendable {
    enum Kind: String, Codable, Sendable { case started, stopped, connected, disconnected, woke, slept, unlocked, locked, cleared }
    var id = UUID()
    var time: Date
    var kind: Kind
    var name: String?
    var detail: String?
    var photo: String?
    var photoError: String?
    var notifyError: String?

    var photoFile: String { id.uuidString + ".jpg" }

    /// Each group has its own limit, so plugging a device in and out can't push out unlocks and their photos.
    fileprivate var group: Int {
        switch kind {
        case .connected, .disconnected: 0
        case .woke, .slept: 1
        case .started, .stopped, .unlocked, .locked, .cleared: 2
        }
    }
}

/// The log without any system hooks, so its rules can be tested.
struct ActivityState: Codable, Equatable, Sendable {
    static let limit = 500
    var events = [Activity]()
    var present = [String: Device]()
    var asleep = false
    var locked = false
    /// False until connected devices were recorded once. Missing in older logs, which always had them.
    var baseline: Bool?

    mutating func add(_ event: Activity) {
        // Disconnections are confirmed late, so keep the list ordered by time.
        let index = events.firstIndex { $0.time <= event.time } ?? events.endIndex
        events.insert(event, at: index)
        if events.count(where: { $0.group == event.group }) > Self.limit,
           let oldest = events.lastIndex(where: { $0.group == event.group }) { events.remove(at: oldest) }
    }

    mutating func begin(firstRun: Bool, asleep: Bool, locked: Bool, at time: Date, note: String? = nil) {
        let crashed = !firstRun && events.first.map { $0.kind != .stopped } == true
        if firstRun { baseline = false }
        self.asleep = asleep
        self.locked = locked
        add(Activity(time: time, kind: .started, detail: note ?? (crashed ? "The previous session ended unexpectedly" : nil)))
    }

    /// Compares what is attached with the last session. An incomplete list can't show that something is gone.
    mutating func reconcile(found: [String: Device], complete: Bool, at time: Date) {
        if baseline == false {
            let names = found.values.map(\.name).sorted()
            if !names.isEmpty, let index = events.firstIndex(where: { $0.kind == .started && $0.time == time }) {
                events[index].detail = [events[index].detail, "Already connected: " + names.joined(separator: ", ")]
                    .compactMap { $0 }.joined(separator: ". ")
            }
            present = found
            baseline = true
            return
        }
        if complete {
            for device in present.values.filter({ found[$0.key] == nil }).sorted(by: { $0.key < $1.key }) {
                present[device.key] = nil
                add(Activity(time: time, kind: .disconnected, name: device.name, detail: device.detail + " · Gone when Lookout started"))
            }
        }
        for device in found.values.filter({ present[$0.key] == nil }).sorted(by: { $0.key < $1.key }) {
            present[device.key] = device
            add(Activity(time: time, kind: .connected, name: device.name, detail: device.detail + " · Found when Lookout started"))
        }
    }

    mutating func connect(_ device: Device, at time: Date) {
        guard present.updateValue(device, forKey: device.key) == nil else { return }
        add(Activity(time: time, kind: .connected, name: device.name, detail: device.detail))
    }

    mutating func disconnect(_ key: String, at time: Date) {
        guard let device = present.removeValue(forKey: key) else { return }
        add(Activity(time: time, kind: .disconnected, name: device.name, detail: device.detail))
    }

    /// Returns the new event, or nil when macOS repeats a state it already reported.
    mutating func session(_ kind: Activity.Kind, at time: Date) -> Activity? {
        switch kind {
        case .woke: guard asleep else { return nil }; asleep = false
        case .slept: guard !asleep else { return nil }; asleep = true
        case .locked: guard !locked else { return nil }; locked = true
        case .unlocked: guard locked else { return nil }; locked = false
        default: break
        }
        let event = Activity(time: time, kind: kind)
        add(event)
        return event
    }
}

/// ChatGPT's Computer Use can unlock the Mac by itself. It covers the screen while it works on a Mac it unlocked.
enum ChatGPT {
    static let note = "Likely unlocked by ChatGPT (Computer Use)"
    private static let helper = "com.openai.sky.CUAService.guardian"

    /// The cover can appear slightly after the unlock.
    static func unlocked() async -> Bool {
        for attempt in 0..<10 {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(200)) }
            if await Task.detached(operation: { covering() }).value { return true }
        }
        return false
    }

    /// The helper keeps running after its work is done, so only its visible cover counts.
    private static func covering() -> Bool {
        let pids = NSRunningApplication.runningApplications(withBundleIdentifier: helper).map(\.processIdentifier)
        guard !pids.isEmpty,
              let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] else { return false }
        return pids.contains { pid in
            windows.contains { ($0[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value == pid } && signed(pid)
        }
    }

    /// Any app can use this bundle identifier, but only OpenAI can sign with its team.
    private static func signed(_ pid: pid_t) -> Bool {
        var code: SecCode?
        var requirement: SecRequirement?
        let text = "anchor apple generic and identifier \"\(helper)\" and certificate leaf[subject.OU] = \"2DC432GLL2\""
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess,
              SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let code, let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}

/// Takes one still with the built-in camera. macOS lights the camera indicator while it runs.
private final class Snapshot: NSObject, AVCapturePhotoCaptureDelegate, @unchecked Sendable {
    // The session is confined to this queue. Starting it can block, so the continuation has its own lock.
    private let queue = DispatchQueue(label: "local.inzn.Lookout.camera")
    private let session = AVCaptureSession()
    private let output = AVCapturePhotoOutput()
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Never>?

    private static func camera() -> AVCaptureDevice? {
        let found = AVCaptureDevice.DiscoverySession(deviceTypes: [.builtInWideAngleCamera, .external],
                                                     mediaType: .video, position: .unspecified).devices
            .filter {
                !$0.isSuspended && !$0.isContinuityCamera
                    // Software cameras such as OBS don't show the room.
                    && $0.transportType != 0x76697274 // 'virt', kIOAudioDeviceTransportTypeVirtual
            }
        return found.first { $0.deviceType == .builtInWideAngleCamera } ?? found.first
    }

    private var waiting: Bool { lock.withLock { continuation != nil } }

    func take() async -> Data? {
        await withCheckedContinuation { continuation in
            lock.withLock { self.continuation = continuation }
            queue.async { self.begin(retry: true) }
            // Runs elsewhere so that a stalled camera can't hold it up.
            DispatchQueue.global().asyncAfter(deadline: .now() + 10) { self.finish(nil) }
        }
    }

    private func begin(retry: Bool) {
        guard waiting else { return }
        guard let camera = Self.camera(), let input = try? AVCaptureDeviceInput(device: camera) else {
            // The camera can take a moment to return after sleep.
            if retry { queue.asyncAfter(deadline: .now() + 1) { self.begin(retry: false) } } else { finish(nil) }
            return
        }
        session.beginConfiguration()
        if session.canAddInput(input) { session.addInput(input) }
        if session.canAddOutput(output) { session.addOutput(output) }
        if session.canSetSessionPreset(.hd1280x720) { session.sessionPreset = .hd1280x720 }
        session.commitConfiguration()
        guard session.inputs.count == 1, session.outputs.count == 1 else { return finish(nil) }
        session.startRunning()
        guard waiting else { return session.stopRunning() }
        // Give exposure time to settle, otherwise the frame is nearly black.
        queue.asyncAfter(deadline: .now() + 0.8) { self.capture(retry: true) }
    }

    private func capture(retry: Bool) {
        guard waiting else { return }
        guard session.isRunning, output.connection(with: .video)?.isActive == true,
              output.availablePhotoCodecTypes.contains(.jpeg) else {
            if retry { queue.asyncAfter(deadline: .now() + 1) { self.capture(retry: false) } } else { finish(nil) }
            return
        }
        output.capturePhoto(with: AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg]), delegate: self)
    }

    private func finish(_ data: Data?) {
        let pending = lock.withLock { () -> CheckedContinuation<Data?, Never>? in
            defer { continuation = nil }
            return continuation
        }
        guard let pending else { return }
        queue.async { if self.session.isRunning { self.session.stopRunning() } }
        pending.resume(returning: data)
    }

    func photoOutput(_ output: AVCapturePhotoOutput, didFinishProcessingPhoto photo: AVCapturePhoto, error: Error?) {
        finish(error == nil ? photo.fileDataRepresentation() : nil)
    }
}

/// Reports USB, Thunderbolt and drive changes on the main queue, starting with whatever is already attached.
@MainActor final class DeviceMonitor {
    private let port = IONotificationPortCreate(kIOMainPortDefault)
    private let disks = DASessionCreate(kCFAllocatorDefault)
    private var iterators = [io_iterator_t]()
    private var keys = [UInt64: String]()
    private var diskKeys = [String: String]()
    private(set) var complete = true
    fileprivate var onConnect: ((Device) -> Void)?
    fileprivate var onDisconnect: ((String) -> Void)?

    // C callbacks hold an unretained pointer, so the monitor must live as long as the app.
    func start() {
        let context = Unmanaged.passUnretained(self).toOpaque()
        if let port {
            IONotificationPortSetDispatchQueue(port, .main)
            for name in ["IOUSBHostDevice", "IOThunderboltSwitch"] {
                var added: io_iterator_t = 0, removed: io_iterator_t = 0
                // Watch removals first, so a device can't leave unnoticed between the two registrations.
                if IOServiceAddMatchingNotification(port, kIOTerminatedNotification, IOServiceMatching(name), { context, iterator in
                    guard let context else { return }
                    let address = UInt(bitPattern: context)
                    MainActor.assumeIsolated { DeviceMonitor.at(address).removed(iterator) }
                }, context, &removed) == KERN_SUCCESS {
                    iterators.append(removed)
                    self.removed(removed)
                } else { complete = false }
                if IOServiceAddMatchingNotification(port, kIOMatchedNotification, IOServiceMatching(name), { context, iterator in
                    guard let context else { return }
                    let address = UInt(bitPattern: context)
                    MainActor.assumeIsolated { DeviceMonitor.at(address).added(iterator) }
                }, context, &added) == KERN_SUCCESS {
                    iterators.append(added)
                    self.added(added)
                } else { complete = false }
            }
        } else { complete = false }
        if let disks {
            DARegisterDiskAppearedCallback(disks, nil, { disk, context in
                guard let context, let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }),
                      let description = DADiskCopyDescription(disk) as? [String: Any],
                      let device = Device.disk(description) else { return }
                let address = UInt(bitPattern: context)
                MainActor.assumeIsolated { DeviceMonitor.at(address).diskAdded(bsd, device) }
            }, context)
            DARegisterDiskDisappearedCallback(disks, nil, { disk, context in
                guard let context, let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }) else { return }
                let address = UInt(bitPattern: context)
                MainActor.assumeIsolated { DeviceMonitor.at(address).diskRemoved(bsd) }
            }, context)
            DASessionSetDispatchQueue(disks, .main)
        } else { complete = false }
    }

    private static func at(_ address: UInt) -> DeviceMonitor {
        Unmanaged<DeviceMonitor>.fromOpaque(UnsafeRawPointer(bitPattern: address)!).takeUnretainedValue()
    }

    // Draining the iterator also arms the next notification.
    private func each(_ iterator: io_iterator_t, _ body: (io_object_t, UInt64) -> Void) {
        while case let service = IOIteratorNext(iterator), service != 0 {
            var id: UInt64 = 0
            if IORegistryEntryGetRegistryEntryID(service, &id) == KERN_SUCCESS { body(service, id) }
            IOObjectRelease(service)
        }
    }

    private func added(_ iterator: io_iterator_t) {
        each(iterator) { service, id in
            var raw: Unmanaged<CFMutableDictionary>?
            guard IORegistryEntryCreateCFProperties(service, &raw, kCFAllocatorDefault, 0) == KERN_SUCCESS,
                  let properties = raw?.takeRetainedValue() as? [String: Any],
                  let device = IOObjectConformsTo(service, "IOUSBHostDevice") != 0
                    ? Device.usb(properties) : Device.thunderbolt(properties) else { return }
            keys[id] = device.key
            onConnect?(device)
        }
    }

    private func removed(_ iterator: io_iterator_t) {
        each(iterator) { _, id in
            if let key = keys.removeValue(forKey: id) { onDisconnect?(key) }
        }
    }

    private func diskAdded(_ bsd: String, _ device: Device) {
        diskKeys[bsd] = device.key
        onConnect?(device)
    }

    private func diskRemoved(_ bsd: String) {
        if let key = diskKeys.removeValue(forKey: bsd) { onDisconnect?(key) }
    }
}

@MainActor final class ActivityLog: ObservableObject {
    @Published private(set) var state = ActivityState()
    @Published private(set) var photos = UserDefaults.standard.bool(forKey: "activityPhotos")
    @Published private(set) var camera = AVCaptureDevice.authorizationStatus(for: .video)
    @Published private(set) var saveError: String?
    @Published private(set) var monitorError: String?
    @Published private(set) var notifies = UserDefaults.standard.bool(forKey: "unlockNotify")
    @Published private(set) var topic = UserDefaults.standard.string(forKey: "unlockTopic") ?? ""
    @Published private(set) var testResult: String?
    private let folder: URL
    private let monitor = DeviceMonitor()
    private var starting: [String: Device]? = [:]
    private var startupRemovals = [(device: Device, time: Date)]()
    private var removals = [String: Task<Void, Never>]()
    private var sends = [UUID: Task<Void, Never>]()
    private var shot: Task<Data?, Never>?
    private var firstRun = true
    private var startNote: String?
    private var laterSave: Task<Void, Never>?
    private var canSave = true
    private var sleeping = false
    private var settledAt = Date.distantPast

    private var file: URL { folder.appending(path: "activity.json") }
    /// USB devices drop out and return as the Mac wakes.
    private var settling: Bool { sleeping || Date() < settledAt }
    var canClear: Bool { !state.events.isEmpty && !(state.events.count == 1 && state.events[0].kind == .cleared) }

    init() {
        let parent = URL.applicationSupportDirectory.appending(path: Bundle.main.bundleIdentifier ?? "local.inzn.Lookout")
        folder = parent.appending(path: "Activity")
        let files = FileManager.default
        if (try? files.attributesOfItem(atPath: folder.path))?[.type] as? FileAttributeType == .typeSymbolicLink {
            // Cleaning up photos would delete files somewhere else.
            canSave = false
            saveError = "The activity folder was replaced by a link. New entries won’t be kept after Lookout quits."
            return
        }
        if let data = try? Data(contentsOf: file), let saved = try? JSONDecoder().decode(ActivityState.self, from: data) {
            state = saved
            firstRun = false
        } else if let names = try? files.contentsOfDirectory(atPath: folder.path), names.contains(where: { $0 != ".DS_Store" }) {
            // Set the whole folder aside, because saving a new log would remove the photos of the old one.
            let aside = parent.appending(path: "Activity-unreadable-\(Int(Date().timeIntervalSince1970))")
            do {
                try files.moveItem(at: folder, to: aside)
                startNote = "The previous log couldn’t be read and was set aside"
            } catch {
                canSave = false
                saveError = "The saved activity can’t be read. New entries won’t be kept after Lookout quits."
            }
        } else if UserDefaults.standard.bool(forKey: "activityLogged") {
            startNote = "The previous log is missing"
        }
        let private700: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: private700)
        try? FileManager.default.setAttributes(private700, ofItemAtPath: folder.path)
    }

    func start() {
        let began = Date()
        state.begin(firstRun: firstRun, asleep: CGDisplayIsAsleep(CGMainDisplayID()) != 0, locked: Self.screenLocked, at: began, note: startNote)
        observeSession()
        save()
        if saveError == nil { UserDefaults.standard.set(true, forKey: "activityLogged") }
        monitor.onConnect = { [weak self] in self?.connected($0) }
        monitor.onDisconnect = { [weak self] in self?.disconnected($0) }
        monitor.start()
        if !monitor.complete { monitorError = "Some device connections can’t be monitored." }
        // Existing drives arrive asynchronously. Collect them before comparing with the last session.
        Task {
            try? await Task.sleep(for: .seconds(5))
            var found = starting ?? [:]
            starting = nil
            let gone = startupRemovals.filter { found[$0.device.key] == nil }
            for (device, _) in gone { found[device.key] = device }
            state.reconcile(found: found, complete: monitor.complete, at: began)
            for (device, time) in gone { state.disconnect(device.key, at: time) }
            startupRemovals = []
            save()
        }
    }

    func stop() {
        resolveRemovals(record: true)
        state.add(Activity(time: Date(), kind: .stopped))
        save()
    }

    private func resolveRemovals(record: Bool) {
        for (key, task) in removals {
            task.cancel()
            if record { state.disconnect(key, at: Date()) } else { state.present[key] = nil }
        }
        removals = [:]
    }

    private func connected(_ device: Device) {
        if starting != nil { starting?[device.key] = device; return }
        if let removal = removals.removeValue(forKey: device.key) { removal.cancel(); return }
        state.connect(device, at: Date())
        saveSoon()
    }

    private func disconnected(_ key: String) {
        let time = Date()
        if starting != nil {
            if let device = starting?.removeValue(forKey: key) { startupRemovals.append((device, time)) }
            return
        }
        guard settling else {
            state.disconnect(key, at: time)
            saveSoon()
            return
        }
        removals[key]?.cancel()
        // Only log devices that stay away after waking. Counts awake time, so sleep doesn't use it up.
        removals[key] = Task {
            try? await Task.sleep(for: .seconds(4), clock: .suspending)
            guard !Task.isCancelled else { return }
            removals[key] = nil
            state.disconnect(key, at: time)
            save()
        }
    }

    private static var screenLocked: Bool {
        (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool == true
    }

    private func observeSession() {
        let workspace = NSWorkspace.shared.notificationCenter
        observe(workspace, NSWorkspace.willSleepNotification) {
            $0.sleeping = true
            // Closing the lid can put the Mac to sleep before the display reports it.
            $0.record(.slept)
        }
        observe(workspace, NSWorkspace.didWakeNotification) { $0.settle() }
        // The system can wake in the background with the display off. Only the display means someone may be there.
        observe(workspace, NSWorkspace.screensDidWakeNotification) {
            if $0.sleeping { $0.settle() }
            // Catches up if the lock itself went unnoticed. Otherwise the coming unlock would be ignored.
            if Self.screenLocked { $0.record(.locked) }
            $0.record(.woke)
        }
        observe(workspace, NSWorkspace.screensDidSleepNotification) { $0.record(.slept) }
        // macOS has no public API for these, but the names have been stable for many releases.
        // Lookout is rarely the active app, and macOS holds these back for inactive apps by default.
        let distributed = DistributedNotificationCenter.default()
        distributed.addObserver(self, selector: #selector(screenLocked(_:)), name: Notification.Name("com.apple.screenIsLocked"),
                                object: nil, suspensionBehavior: .deliverImmediately)
        distributed.addObserver(self, selector: #selector(screenUnlocked(_:)), name: Notification.Name("com.apple.screenIsUnlocked"),
                                object: nil, suspensionBehavior: .deliverImmediately)
    }

    @objc private func screenLocked(_ notification: Notification) { confirm(.locked) }
    @objc private func screenUnlocked(_ notification: Notification) { confirm(.unlocked) }

    private func observe(_ center: NotificationCenter, _ name: Notification.Name, _ action: @escaping @MainActor @Sendable (ActivityLog) -> Void) {
        center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { if let self { action(self) } }
        }
    }

    private func settle() {
        sleeping = false
        settledAt = Date() + 10
    }

    /// Any app can post these notifications, so only believe them once macOS reports the same state.
    /// Otherwise a made-up lock and unlock would take a photo.
    private func confirm(_ kind: Activity.Kind) {
        let time = Date(), locked = kind == .locked
        if Self.screenLocked == locked { return record(kind, at: time) }
        Task {
            for _ in 0..<60 {
                try? await Task.sleep(for: .milliseconds(50))
                if Self.screenLocked == locked { return record(kind, at: time) }
            }
        }
    }

    private func record(_ kind: Activity.Kind, at time: Date = Date()) {
        guard let event = state.session(kind, at: time) else { return }
        save()
        guard kind == .unlocked else { return }
        let source = Task { () -> String? in
            guard await ChatGPT.unlocked() else { return nil }
            if let index = state.events.firstIndex(where: { $0.id == event.id }) {
                state.events[index].detail = ChatGPT.note
                save()
            }
            return ChatGPT.note
        }
        let photo = photos ? photograph(event.id) : nil
        if notifies { notify(event, source: source, photo: photo) }
    }

    private func notify(_ event: Activity, source: Task<String?, Never>, photo: Task<Data?, Never>?) {
        let id = event.id, url = Ntfy.endpoint(topic)
        // Saved first, so the entry still says so if Lookout is stopped before the alert is out.
        note(id, "Notification not sent yet")
        sends[id] = Task {
            var sent = false
            let image = await photo?.value
            let source = await source.value
            guard !Task.isCancelled else { return }
            // Delivery can be delayed while offline, so the message carries the time of the unlock.
            if let url {
                sent = await Ntfy.send("Mac unlocked", Ntfy.unlockMessage(event.time, source: source),
                                       photo: { self.wantsPhoto(id) ? image : nil }, to: url, retryFor: .seconds(3600))
            }
            guard !Task.isCancelled else { return }
            sends[id] = nil
            note(id, sent ? nil : "Notification couldn’t be sent")
        }
    }

    private func note(_ id: UUID, _ text: String?) {
        guard let index = state.events.firstIndex(where: { $0.id == id }) else { return }
        state.events[index].notifyError = text
        save()
    }

    var isSending: Bool { !sends.isEmpty }

    private func cancelSends() {
        for (id, task) in sends {
            task.cancel()
            note(id, "Notification cancelled")
        }
        sends = [:]
    }

    func setNotifies(_ enabled: Bool) {
        if enabled && topic.isEmpty { setTopic(Ntfy.newTopic()) }
        if !enabled { cancelSends() }
        notifies = enabled
        UserDefaults.standard.set(enabled, forKey: "unlockNotify")
    }

    func setTopic(_ text: String) {
        guard text != topic else { return }
        cancelSends()
        topic = text
        testResult = nil
        UserDefaults.standard.set(text, forKey: "unlockTopic")
    }

    func testNotification() {
        guard let url = Ntfy.endpoint(topic) else { return }
        testResult = "Sending…"
        Task {
            let sent = await Ntfy.send("Lookout test", "Unlock notifications are working.", to: url, retryFor: .seconds(10))
            if Ntfy.endpoint(topic) == url { testResult = sent ? "Sent" : "Couldn’t send" }
        }
    }

    /// False once the switch is off or the entry was cleared.
    private func wantsPhoto(_ id: UUID) -> Bool { photos && state.events.contains { $0.id == id } }

    private func photograph(_ id: UUID) -> Task<Data?, Never> {
        let previous = shot
        let task = Task { () -> Data? in
            _ = await previous?.value
            guard wantsPhoto(id) else { return nil }
            refreshCamera()
            var name: String?
            var problem: String?
            var image: Data?
            if camera != .authorized {
                problem = "No photo – camera access is off"
            } else if let data = await Snapshot().take() {
                guard wantsPhoto(id) else { return nil }
                image = data
                let file = id.uuidString + ".jpg"
                do {
                    try write(data, to: folder.appending(path: file))
                    name = file
                } catch { problem = "Photo couldn’t be saved" }
            } else {
                problem = "No photo – camera unavailable"
            }
            guard let index = state.events.firstIndex(where: { $0.id == id }) else { return nil }
            state.events[index].photo = name
            state.events[index].photoError = problem
            save()
            return image
        }
        shot = task
        return task
    }

    func setPhotos(_ enabled: Bool) {
        photos = enabled
        UserDefaults.standard.set(enabled, forKey: "activityPhotos")
        if enabled { requestCamera() }
    }

    func requestCamera() {
        refreshCamera()
        switch camera {
        case .notDetermined:
            Task {
                _ = await AVCaptureDevice.requestAccess(for: .video)
                refreshCamera()
            }
        case .denied:
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera") { NSWorkspace.shared.open(url) }
        default: break
        }
    }

    func refreshCamera() {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        if status != camera { camera = status }
    }

    func photoURL(_ event: Activity) -> URL? {
        // The log can be edited, so never follow it to another file.
        event.photo == event.photoFile ? folder.appending(path: event.photoFile) : nil
    }

    func clear() {
        resolveRemovals(record: false)
        state.events = []
        // Leave a marker so an emptied log is recognizable.
        state.add(Activity(time: Date(), kind: .cleared))
        save()
    }

    private func write(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Keeps a device that connects over and over from writing the log each time.
    private func saveSoon() {
        guard laterSave == nil else { return }
        laterSave = Task {
            try? await Task.sleep(for: .milliseconds(500))
            if !Task.isCancelled { save() }
        }
    }

    private func save() {
        laterSave?.cancel()
        laterSave = nil
        guard canSave else { return }
        do {
            try write(JSONEncoder().encode(state), to: file)
            saveError = nil
        } catch {
            saveError = "Activity couldn’t be saved: " + error.localizedDescription
            return
        }
        // Photos live exactly as long as their entry.
        let kept = Set(state.events.compactMap(\.photo))
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        for url in files where url.pathExtension == "jpg" && !kept.contains(url.lastPathComponent)
            && UUID(uuidString: url.deletingPathExtension().lastPathComponent) != nil {
            try? FileManager.default.removeItem(at: url)
        }
    }
}
