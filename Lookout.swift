import Combine
import ServiceManagement
import SwiftUI
import Network

@MainActor final class Watch: ObservableObject {
    @Published var history = (try? JSONDecoder().decode([Event].self, from: UserDefaults.standard.data(forKey: "events") ?? Data())) ?? []
    @Published var reviewed = UserDefaults.standard.object(forKey: "review") as? Date
    @Published var checked: Date?
    @Published var busy = false
    @Published var ip = ""
    @Published var signal = 0
    @Published var reference = (try? JSONDecoder().decode(Event.self, from: UserDefaults.standard.data(forKey: "reference") ?? Data()))
    private let monitor = NWPathMonitor()
    private var timer: Timer?
    private var refreshTask: Task<Void, Never>?
    private var debounceTask: Task<Void, Never>?
    private var scanning = false
    private var retryRequested = false
    private var pathRetries = 0

    private var state: WatchState {
        WatchState(history: history, reference: reference, reviewed: reviewed, checked: checked)
    }
    var current: Reading? { state.current }
    var audit: Audit? { state.audit }
    var differences: [String] { state.differences }
    var needsReview: Bool { state.needsReview }
    var warning: Bool { state.warning }
    var showsWarningIcon: Bool { state.showsWarningIcon }
    var canAcknowledge: Bool { state.canAcknowledge }
    var headline: String { state.headline }
    var message: String { state.message }

    func setReference(_ event: Event?) {
        reference = event
        if let event {
            if let encoded = try? JSONEncoder().encode(event) {
                UserDefaults.standard.set(encoded, forKey: "reference")
            }
            if event.time == history.first?.time { acknowledge() }
        } else { UserDefaults.standard.removeObject(forKey: "reference") }
    }
    @Published var login = SMAppService.mainApp.status
    @Published var loginError: String?
    func setLogin(_ enabled: Bool) {
        loginError = nil
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
        } catch { loginError = error.localizedDescription }
        login = SMAppService.mainApp.status
    }
    init() {
        if CommandLine.arguments.contains("--enable-login"), login == .notRegistered {
            setLogin(true)
        }
        monitor.pathUpdateHandler = { [weak self] _ in Task { @MainActor in
            self?.schedulePathRefresh(delay: .milliseconds(600), resetRetries: true)
        } }
        monitor.start(queue: DispatchQueue(label: "path"))
        let scheduled = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        scheduled.tolerance = 3
        timer = scheduled
    }
    private func schedulePathRefresh(delay: Duration, resetRetries: Bool) {
        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            self.debounceTask = nil
            self.refreshTask?.cancel()
            self.refreshTask = nil
            self.scanning = false
            self.busy = false
            if resetRetries { self.pathRetries = 0 }
            self.refresh(force: true)
        }
    }
    func refresh(force: Bool = false) {
        if force {
            debounceTask?.cancel()
            debounceTask = nil
        }
        guard !scanning else {
            if force && !busy {
                retryRequested = true
                busy = true
            }
            return
        }
        scanning = true
        if force || checked == nil { busy = true }
        refreshTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let (reading, address, strength) = await Reading.scan()
            guard !Task.isCancelled else { return }
            let changed = history.first?.reading != reading
            let probe = changed || force || retryRequested || checked == nil || (audit?.date.timeIntervalSinceNow ?? -999) < -300
            retryRequested = false
            if probe {
                busy = true
                let report = await Audit.run(reading)
                guard !Task.isCancelled else { return }
                let finalReading = await Reading.scan().0
                guard !Task.isCancelled else { return }
                // A network switch can split one set of probes across two paths.
                if finalReading != reading {
                    scanning = false
                    busy = false
                    refreshTask = nil
                    if pathRetries < 3 {
                        pathRetries += 1
                        checked = nil
                        schedulePathRefresh(delay: .seconds(pathRetries), resetRetries: false)
                    } else {
                        pathRetries = 0
                    }
                    return
                }
                pathRetries = 0
                var changes = audit.map { report.changes(from: $0) } ?? []
                if changed && !history.isEmpty { changes.insert("Wi-Fi or DNS settings", at: 0) }
                if changed || !changes.isEmpty || history.isEmpty {
                    let event = Event(time: Date(), reading: reading, audit: report,
                                      changes: changes.isEmpty ? nil : changes)
                    history = [event] + history.prefix(49)
                } else {
                    history[0].audit = report
                }
                save()
            }
            ip = address
            signal = strength
            checked = Date()
            scanning = false
            busy = false
            refreshTask = nil
        }
    }
    func clearHistory() {
        guard !scanning, !busy, history.count > 1 else { return }
        history = Array(history.prefix(1))
        save()
    }
    func save() {
        if let encoded = try? JSONEncoder().encode(history) {
            UserDefaults.standard.set(encoded, forKey: "events")
        }
    }
    func acknowledge() {
        reviewed = history.first?.time
        UserDefaults.standard.set(reviewed, forKey: "review")
    }
}

@main struct Lookout: App {
    @NSApplicationDelegateAdaptor(StatusController.self) private var status
    var body: some Scene { Settings { EmptyView() } }
}

private final class MenuPanel: NSPanel {
    var onCancel: (() -> Void)?
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) {
        if let onCancel { onCancel() } else { orderOut(nil) }
    }
}

@MainActor final class StatusController: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let watch = Watch()
    private let activity = ActivityLog()
    private let updates = Updates()
    private let panel = MenuPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                                  backing: .buffered, defer: false)
    private var outsideClick: Any?
    private var contentSize = NSSize(width: 394, height: 240)
    private var item: NSStatusItem?
    private final class SelectionBackground: NSView {
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
        override func draw(_ dirtyRect: NSRect) {
            NSColor.labelColor.withAlphaComponent(0.16).setFill()
            NSBezierPath(roundedRect: bounds, xRadius: bounds.height / 2, yRadius: bounds.height / 2).fill()
        }
    }
    private let selection = SelectionBackground()
    private var observation: AnyCancellable?
    private var quitTimer: Timer?

    /// Quitting right after an unlock shouldn't swallow its alert.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard activity.isSending else { return .terminateNow }
        let deadline = Date() + 5
        let timer = Timer(timeInterval: 0.1, repeats: true) { _ in
            MainActor.assumeIsolated {
                guard !self.activity.isSending || Date() > deadline else { return }
                self.quitTimer?.invalidate()
                NSApp.reply(toApplicationShouldTerminate: true)
            }
        }
        quitTimer = timer
        RunLoop.main.add(timer, forMode: .common)
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) { activity.stop() }

    func applicationDidFinishLaunching(_ notification: Notification) {
        activity.start()
        updates.start()
        let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item = status
        status.autosaveName = "Item-0"
        guard let button = status.button else { return }
        updateIcon()
        // AppKit releases the button highlight on mouse up. Keep a separate
        // rounded background visible for the full lifetime of the popover.
        selection.frame = button.bounds.insetBy(dx: 0, dy: 0.5)
        selection.autoresizingMask = [.width, .height]
        selection.isHidden = true
        selection.setAccessibilityElement(false)
        button.addSubview(selection)
        button.target = self
        button.action = #selector(toggle)
        // Show on press, like a native menu, even if the user holds the button down.
        button.sendAction(on: [.leftMouseDown, .rightMouseDown])
        observation = watch.objectWillChange.receive(on: DispatchQueue.main).sink { [weak self] _ in
            self?.updateIcon()
        }

        panel.title = "Lookout"
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.hidesOnDeactivate = false
        panel.level = .popUpMenu
        panel.animationBehavior = .none
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .transient]
        panel.delegate = self
        panel.onCancel = { [weak self] in self?.dismiss() }
        let content = Panel(watch: watch, activity: activity, updates: updates)
            .fixedSize(horizontal: false, vertical: true)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(.white.opacity(0.17)))
            .onGeometryChange(for: CGSize.self) { $0.size } action: { [weak self] size in
                guard let self, size.width > 0, size.height > 0 else { return }
                self.contentSize = size
                if self.panel.isVisible { self.positionPanel() }
            }
        let host = NSHostingController(rootView: content)
        host.sizingOptions = []
        panel.contentViewController = host
        contentSize = host.sizeThatFits(in: CGSize(width: 394, height: 1000))
        panel.setContentSize(contentSize)
        host.view.layoutSubtreeIfNeeded()
    }

    private func positionPanel() {
        guard let button = item?.button, let window = button.window, let screen = window.screen else { return }
        let anchor = window.convertToScreen(button.convert(button.bounds, to: nil))
        let width = ceil(contentSize.width), height = ceil(contentSize.height)
        let visible = screen.visibleFrame
        let x = min(max(anchor.midX - width / 2, visible.minX + 6), visible.maxX - width - 6)
        let top = min(anchor.minY, visible.maxY) - 1
        let y = max(visible.minY + 6, floor(top) - height)
        panel.setFrame(NSRect(x: round(x), y: y, width: width, height: height),
                       display: true, animate: false)
        panel.invalidateShadow()
    }

    private func updateIcon() {
        let warning = watch.warning
        item?.button?.image = warning ? MenuIcon.warning : MenuIcon.normal
        item?.button?.setAccessibilityLabel(warning ? "Lookout – Review DNS" : "Lookout")
    }

    @objc private func toggle() {
        if panel.isVisible {
            if panel.attachedSheet != nil {
                panel.makeKeyAndOrderFront(nil)
            } else {
                dismiss()
            }
            return
        }
        positionPanel()
        selection.isHidden = false
        activity.refreshCamera()
        panel.makeKeyAndOrderFront(nil)
        outsideClick = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]) { [weak self] _ in
            let location = NSEvent.mouseLocation
            Task { @MainActor in
                guard let self, self.panel.isVisible, self.panel.attachedSheet == nil, !self.isOnButton(location) else { return }
                self.dismiss()
            }
        }
        Task { @MainActor in
            let status = await Task.detached { SMAppService.mainApp.status }.value
            if status != watch.login { watch.login = status }
        }
    }

    private func isOnButton(_ point: NSPoint) -> Bool {
        guard let button = item?.button, let window = button.window else { return false }
        return window.convertToScreen(button.convert(button.bounds, to: nil)).contains(point)
    }

    func windowDidResignKey(_ notification: Notification) {
        if panel.attachedSheet == nil { dismiss() }
    }

    private func dismiss() {
        if let outsideClick { NSEvent.removeMonitor(outsideClick) }
        outsideClick = nil
        selection.isHidden = true
        if panel.isVisible { panel.orderOut(nil) }
    }
}

/// Read only by `PinnedHeader`, so scrolling doesn't rebuild the whole panel every frame.
@MainActor @Observable private final class HeaderScroll {
    var offset: CGFloat = 0
}

private struct PinnedHeader: ViewModifier {
    let scroll: HeaderScroll
    let inset: CGFloat
    func body(content: Content) -> some View { content.offset(y: inset - scroll.offset) }
}

struct Panel: View {
    @ObservedObject var watch: Watch
    @ObservedObject var activity: ActivityLog
    @ObservedObject var updates: Updates
    @State private var tab = 0
    @State private var copied = ""
    private let panelSpacing: CGFloat = 13
    private let titleHeight: CGFloat = 23
    private let topInset: CGFloat = 16
    private let pinnedInset: CGFloat = 8
    private var tabOrigin: CGFloat { topInset + titleHeight + panelSpacing }
    @State private var scroll = HeaderScroll()
    @State private var pageHeights: [Int: CGFloat] = [:]
    @State private var firstEntryHeight: CGFloat = 0

    private var viewport: CGFloat {
        let header = tabOrigin + SectionPicker.height + panelSpacing
        let limit: CGFloat
        switch tab {
        case 1: limit = 340 + panelSpacing
        case 2: limit = 300 + panelSpacing
        case 3: limit = max(342, min(470, firstEntryHeight + 10))
        default: limit = 420
        }
        let maximum = header + limit
        return min(maximum, pageHeights[tab] ?? maximum)
    }
    @State private var confirm = false
    @State private var shownActivity = 50
    @State private var pendingReference: Event?
    private let tabs = ["DNS", "Checks", "Network", "History", "Activity"]
    let violet = Color(red: 0.63, green: 0.62, blue: 1)
    var body: some View {
        VStack(spacing: panelSpacing) {
            VStack(spacing: 0) {
                ScrollView {
                    VStack(spacing: panelSpacing) {
                        page
                    }
                    .padding(.top, tabOrigin + SectionPicker.height + panelSpacing)
                    .padding(.bottom, tab == 3 ? 11 : panelSpacing)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { [tab] height in
                        pageHeights[tab] = ceil(height)
                    }
                }
                .gutterScroll()
                .frame(height: viewport)
                .scrollBounceBehavior(.basedOnSize)
                .onScrollGeometryChange(for: CGFloat.self) { geometry in
                    // Rubber-banding belongs to the page, never the header.
                    let travel = max(0, geometry.contentSize.height - geometry.containerSize.height)
                    return min(tabOrigin - pinnedInset, travel, max(0, geometry.contentOffset.y))
                } action: { _, offset in
                    scroll.offset = offset
                }
                .id(tab)
                .overlay(alignment: .top) {
                    VStack(spacing: panelSpacing) {
                        titleRow.frame(height: titleHeight)
                        SectionPicker(selection: $tab, titles: tabs)
                    }
                    .modifier(PinnedHeader(scroll: scroll, inset: topInset))
                }
                .onChange(of: tab) { scroll.offset = 0 }
                Divider()
            }
            let checking = watch.busy || watch.checked == nil
            HStack {
                Button {
                    guard !checking else { return }
                    watch.refresh(force: true)
                    copied = ""
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .symbolEffect(.rotate.clockwise, options: .repeat(.continuous), isActive: checking)
                        .offset(y: -1)
                }
                .allowsHitTesting(!checking)
                .keyboardShortcut("r")
                .help("Refresh DNS checks").accessibilityLabel("Refresh DNS checks")
                if checking { Text("Checking…").foregroundStyle(.secondary) } else if let date = watch.audit?.date { Text(date,style: .time).foregroundStyle(.secondary).monospacedDigit() }
                Spacer()
                Toggle(isOn: Binding(get: { watch.login == .enabled }, set: { watch.setLogin($0) })) {
                    Text("Open at Login").font(.subheadline)
                }
                    .toggleStyle(.switch).tint(violet)
                if tab == 3 {
                    Button("Clear") { confirm = true }.disabled(watch.history.count < 2 || watch.busy)
                        .alert("Clear previous configurations?", isPresented: $confirm) {
                            Button("Clear", role: .destructive) { watch.clearHistory() }
                            Button("Cancel", role: .cancel) {}
                        }
                }
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
            }.controlSize(.small)
                .padding(.top, tab == 3 ? -3 : 0)
            if watch.login == .requiresApproval {
                Button("Allow Lookout in Login Items…") { SMAppService.openSystemSettingsLoginItems() }
            } else if let message = watch.loginError {
                Text(message).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(.horizontal, 16).padding(.bottom, 16).frame(width: 394).background(Color(red: 0.12,green: 0.12,blue: 0.135)).preferredColorScheme(.dark)
    }
    private var titleRow: some View {
        HStack(spacing: 6) {
            Image(nsImage: MenuIcon.normal).renderingMode(.template).resizable().frame(width: 25, height: 22.5)
                .foregroundStyle(violet)
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("Lookout").font(.system(size: 17,weight: .semibold))
                if let version = updates.available {
                    Button("Update to \(version)") { updates.check() }
                        .buttonStyle(.borderedProminent).controlSize(.small).tint(violet)
                } else {
                    Text(updates.version).font(.callout).monospacedDigit().foregroundStyle(.secondary).fixedSize()
                        .accessibilityLabel("Version \(updates.version)")
                    Button("Check for Updates") { updates.check() }.controlSize(.small).fixedSize()
                }
                Spacer()
                if let r = watch.current {
                    let network = [r.name,r.device].filter { !$0.isEmpty }.joined(separator: " · ")
                    Text(network).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary).help(network)
                }
            }
        }
    }

    @ViewBuilder private var page: some View {
        if tab == 4 {
            activityPage
        } else if let r = watch.current {
            if tab == 0 {
                let accent: Color = watch.audit?.anomaly == true ? .red : watch.warning || !watch.differences.isEmpty ? .orange : watch.audit == nil ? .secondary : .mint
                HStack(alignment: .top,spacing: 11) {
                    Image(systemName: watch.showsWarningIcon ? "exclamationmark.circle" : watch.audit == nil ? "clock" : "checkmark.circle.fill").foregroundStyle(accent).font(.title2)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(watch.headline).font(.headline)
                        Text(watch.message)
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false,vertical: true)
                        if watch.audit?.explanation != nil {
                            HStack {
                                Button(watch.busy ? "Checking…" : "Retry") { watch.refresh(force: true) }
                                    .disabled(watch.busy)
                                Button("View checks") { tab = 1 }
                            }.controlSize(.small).padding(.top, 3)
                        } else if watch.canAcknowledge {
                            HStack {
                                Button("Mark reviewed") { watch.acknowledge() }
                                if watch.history.count > 1 { Button("View history") { tab = 3 } }
                            }.controlSize(.small).padding(.top,3)
                        }
                    }
                    Spacer(minLength: 0)
                }.padding(12).background(accent.opacity(0.08),in: RoundedRectangle(cornerRadius: 11))
                    .overlay(RoundedRectangle(cornerRadius: 11).stroke(accent.opacity(0.32)))
                VStack(spacing: 0) {
                    if let a = watch.audit {
                        resolver("globe", "Observed upstream", a.upstream, a, violet)
                        if !r.all.isEmpty { Divider().padding(.leading, 35) }
                    }
                    VStack(spacing: 0) {
                        ForEach(r.all, id: \.self) { ip in
                            let sources = [ip == r.router ? "Router" : local(ip) ? "Local" : "External",
                                           r.offered.contains(ip) ? "DHCP" : "",
                                           r.system.contains(ip) ? "macOS" : ""]
                            resolver(ip == r.router ? "wifi.router" : "server.rack",
                                     sources.filter { !$0.isEmpty }.joined(separator: " · "),
                                     ip, watch.audit, local(ip) ? violet : .orange)
                            if ip != r.all.last { Divider().padding(.leading, 35) }
                        }
                    }
                }
                Text("Akamai samples one DNS path. IPwho.is estimates location. Passing checks can’t rule out compromise.").font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity,alignment: .leading).fixedSize(horizontal: false,vertical: true)
            } else if tab == 1 {
                checksPanel
            } else if tab == 2 {
                VStack(spacing: 12) {
                    if let a = watch.audit {
                        row("DNS checks",a.date.formatted(date:.omitted,time:.standard))
                        row("Random .invalid",a.invalid)
                        row("ipv4only.arpa",a.fixed)
                        Divider()
                    }
                    row(watch.signal < 0 || r.name == "Wi-Fi" ? "Wi-Fi IPv4" : "Interface IPv4",watch.ip)
                    row("Signal",watch.signal < 0 ? "\(watch.signal) dBm" : "")
                    row("DHCP router",r.router)
                    Divider()
                    row("DHCP DNS",r.offered.joined(separator: "\n"))
                    row("macOS DNS",r.system.joined(separator: "\n"))
                }.padding(4)
            } else {
                historyRows
            }
        } else {
            HStack {
                ProgressView().controlSize(.small)
                Text("Checking connection…").foregroundStyle(.secondary)
            }.frame(height: 90)
        }
    }

    private var activityPage: some View {
        VStack(alignment: .leading, spacing: 11) {
            Toggle(isOn: Binding(get: { activity.photos }, set: { activity.setPhotos($0) })) {
                Text("Take a photo on unlock").frame(maxWidth: .infinity, alignment: .leading)
            }.toggleStyle(.switch).controlSize(.small).tint(violet)
            if activity.photos && activity.camera != .authorized {
                if activity.camera == .restricted {
                    Text("Camera access is restricted on this Mac.").font(.callout).foregroundStyle(.orange)
                } else {
                    Button("Allow camera access…") { activity.requestCamera() }.controlSize(.small)
                }
            }
            Toggle(isOn: Binding(get: { activity.notifies }, set: { activity.setNotifies($0) })) {
                Text("Send an ntfy notification on unlock").frame(maxWidth: .infinity, alignment: .leading)
            }.toggleStyle(.switch).controlSize(.small).tint(violet)
                .help("Includes the photo if photos are on. The ntfy server stores it for a while, and anyone who knows the topic can see it.")
            if activity.notifies {
                NtfySettings(activity: activity, draft: activity.topic)
            }
            if let error = activity.monitorError {
                Text(error).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let error = activity.saveError {
                Text(error).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            let events = activity.state.events
            let unread = events.count { $0.kind != .cleared }
            HStack(alignment: .firstTextBaseline) {
                Text(unread == 0 ? "Nothing new" : "\(unread) new").font(.headline).monospacedDigit()
                Spacer()
                Button("Mark as Read") { activity.clear() }.controlSize(.small).disabled(!activity.canClear)
                    .help("Clears the log and deletes its photos.")
            }
            if events.isEmpty { Text("Starting…").foregroundStyle(.secondary) }
            ForEach(events.prefix(shownActivity)) { event in
                ActivityRow(event: event, photo: activity.photoURL(event), violet: violet)
            }
            if events.count > shownActivity {
                Button("Show older") { shownActivity += 50 }.buttonStyle(.link).font(.callout)
            }
        }.padding(.horizontal, 3).padding(.vertical, 4)
    }

    private var historyRows: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(watch.history.enumerated()), id: \.element.time) { index, event in
                let previous = watch.history.dropFirst(index + 1).first
                if index > 0 { Divider().padding(.vertical, 11) }
                HistoryEntry(event: event, previous: previous,
                             current: index == 0,
                             review: index == 0 && watch.showsWarningIcon,
                             needsReview: index == 0 && watch.needsReview,
                             guidance: watch.message,
                             showChecks: { tab = 1 })
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height in
                        if index == 0 { firstEntryHeight = ceil(height) }
                    }
            }
        }
    }

    func resolver(_ symbol: String, _ source: String, _ address: String?, _ audit: Audit?, _ tint: Color) -> some View {
        HStack(spacing: 11) {
            Image(systemName: symbol).font(.system(size: 18)).foregroundStyle(tint).frame(width: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text(source).font(.callout).foregroundStyle(.secondary)
                Text(address ?? "Unavailable").font(.system(size: 14, weight: .medium, design: .monospaced))
                    .textSelection(.enabled).lineLimit(1).minimumScaleFactor(0.65)
                if let ip = address, publicIP(ip) {
                    let label = audit?.labels[ip] ?? (watch.busy ? "Looking up…" : "Location unavailable")
                    Text(label).font(.callout).lineLimit(1).help(label)
                }
            }
            Spacer(minLength: 0)
            if let ip = address {
                if publicIP(ip),
                   let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
                   let url = URL(string: "https://stat.ripe.net/app/launchpad/" + encoded) {
                    Link(destination: url) { Image(systemName: "arrow.up.right").foregroundStyle(violet).frame(width: 22, height: 26) }
                        .help("Look up this IP at RIPEstat").accessibilityLabel("Look up address")
                }
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(ip, forType: .string)
                    copied = ip
                } label: {
                    Image(systemName: copied == ip ? "checkmark" : "doc.on.doc").frame(width: 24, height: 26)
                }.buttonStyle(.plain).help("Copy address").accessibilityLabel("Copy address")
                .task(id: copied) {
                    guard copied == ip else { return }
                    try? await Task.sleep(for: .seconds(1.5))
                    if !Task.isCancelled { copied = "" }
                }
            }
        }.frame(height: address.map(publicIP) == true ? 77 : 59).tint(violet)
    }
    func row(_ label: String,_ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value.isEmpty ? "Unavailable" : value).monospacedDigit().multilineTextAlignment(.trailing).textSelection(.enabled)
        }
    }
}

extension Panel {
    private func section(_ text: String) -> some View {
        Text(text).font(.headline).foregroundStyle(violet)
    }

    @ViewBuilder private var checksPanel: some View {
        if let report = watch.audit, let checks = report.checks {
            VStack(alignment: .leading, spacing: 11) {
                if !report.missingChecks.isEmpty {
                    section("Checks that didn’t finish")
                    ForEach(report.missingChecks, id: \.self) { item in
                        Text(item).font(.callout).fixedSize(horizontal: false, vertical: true)
                    }
                    Text("A missing result alone doesn’t mean the network is compromised.")
                        .foregroundStyle(.secondary).font(.callout)
                    Button(watch.busy ? "Checking…" : "Retry") { watch.refresh(force: true) }
                        .controlSize(.small).disabled(watch.busy)
                    Divider()
                }
                section("DNS comparison")
                ForEach(checks.dns, id: \.host) { item in
                    DisclosureGroup {
                        VStack(spacing: 6) {
                            row("macOS", item.system.joined(separator: ", "))
                            row("Google", item.google.joined(separator: ", "))
                            row("Cloudflare", item.cloudflare.joined(separator: ", "))
                        }.font(.callout).padding(.top, 6)
                    } label: {
                        HStack {
                            Text(item.host)
                            Spacer()
                            Text(item.result.rawValue)
                                .foregroundStyle(item.result == .unexpected ? Color.red : item.result == .different ? Color.orange : .secondary)
                        }
                    }
                }
                Text("Google and Cloudflare use encrypted DNS. Regional routing can change Apple’s addresses.")
                    .font(.callout).foregroundStyle(.secondary)
                Divider()
                section("HTTPS certificates")
                ForEach(checks.tls, id: \.host) { cert in
                    DisclosureGroup {
                        VStack(alignment: .leading, spacing: 6) {
                            row("Trust anchor", cert.name ?? "")
                            Text(cert.anchor ?? "Unavailable").font(.system(.caption,design:.monospaced))
                                .textSelection(.enabled).foregroundStyle(.secondary)
                        }.font(.callout).padding(.top, 6)
                    } label: {
                        HStack {
                            Text(cert.host)
                            Spacer()
                            Text(cert.accepted.map { $0 ? "Accepted" : "Rejected" } ?? "Unavailable")
                                .foregroundStyle(cert.accepted == false ? Color.red : .secondary)
                        }
                    }
                }
                Divider()
                section("Reference")
                let hasValidReference = watch.reference?.audit?.checks != nil
                if let saved = watch.reference, let baseline = saved.audit?.checks {
                    Text(saved.reading.name + " · " + (saved.audit?.date ?? saved.time).formatted())
                    Text(watch.differences.isEmpty ? "No differences observed" : watch.differences.joined(separator: ", "))
                        .foregroundStyle(watch.differences.isEmpty ? Color.secondary : .orange)
                    let changed = checks.machine.changes(from: baseline.machine)
                    if baseline.machine.connection != checks.machine.connection, !changed.isEmpty {
                        Text("Mac settings and the gateway both differ from the reference.").foregroundStyle(.orange)
                    }
                } else {
                    Text("Save a comparison point on a network you trust. Lookout keeps it on this Mac until you replace or remove it.")
                        .foregroundStyle(.secondary)
                }
                HStack {
                    Button(hasValidReference ? "Replace reference…" : "Save reference…") { pendingReference = watch.history.first }
                        .disabled(watch.busy || report.anomaly || report.incomplete || checks.differs)
                        .alert("Use the current settings as a reference?", isPresented: Binding(get: { pendingReference != nil }, set: { if !$0 { pendingReference = nil } }), presenting: pendingReference) { snapshot in
                            Button("Save") { watch.setReference(snapshot) }
                            Button("Cancel", role: .cancel) {}
                        } message: { _ in Text("Only save a connection you trust. Future checks compare DNS, the gateway, certificate anchors and Mac settings with this snapshot.") }
                    if watch.reference != nil { Button("Remove") { watch.setReference(nil) } }
                }.controlSize(.small)
                Divider()
                section("Mac settings")
                let previous = (watch.reference?.audit?.checks != nil ? watch.reference : nil) ?? watch.history.dropFirst().first
                let state = checks.machine
                row("Gateway ID",state.connection.map { String($0.prefix(10)) } ?? "")
                forSettings(state, previous?.audit?.checks?.machine)
                Text("Only fingerprints are stored for trust settings, proxies, profiles and enrollment. A gateway ID can change or be imitated.")
                    .font(.callout).foregroundStyle(.secondary)
            }.padding(.horizontal, 3).padding(.vertical, 4)
        } else {
            Text("Waiting for checks…").foregroundStyle(.secondary)
        }
    }

    private func forSettings(_ state: MachineState, _ previous: MachineState?) -> some View {
        ForEach(MachineState.categories, id: \.self) { key in
            let current = state.fingerprints[key]
            let prior = previous?.fingerprints[key]
            let status = current == nil ? "Unavailable" : prior == nil ? "Recorded" : current == prior ? "Unchanged" : "Changed"
            row(key, (key == "Proxies" && state.proxyEnabled ? "Enabled · " : "") + status)
        }
    }
}

private extension View {
    func gutterScroll() -> some View {
        contentMargins(.horizontal, 16, for: .scrollContent)
            .contentMargins(.trailing, 3, for: .scrollIndicators)
            .padding(.horizontal, -16)
    }
}

private struct HistoryEntry: View {
    let event: Event
    let previous: Event?
    let current: Bool
    let review: Bool
    let needsReview: Bool
    let guidance: String
    let showChecks: () -> Void
    @State private var expanded = false

    private var status: (String, String, Color) {
        guard let audit = event.audit else { return ("No results", "minus.circle", .secondary) }
        if audit.anomaly { return (current ? "Avoid signing in" : audit.title, "exclamationmark.triangle.fill", .red) }
        if audit.checks?.differs == true { return ("DNS answers disagree", "exclamationmark.triangle", .orange) }
        if audit.incomplete { return ("Couldn’t verify", "questionmark.circle.fill", .orange) }
        if review { return (needsReview ? "Review changes" : "Different from reference", "exclamationmark.circle.fill", .orange) }
        if audit.checks == nil { return ("DNS probes passed", "checkmark.circle", .secondary) }
        return ("Checks passed", "checkmark.circle.fill", .mint)
    }

    var body: some View {
        let (title, symbol, tint) = status
        let date = current ? event.audit?.date ?? event.time : event.time
        let changes = event.transitions(from: previous)
        VStack(alignment: .leading, spacing: 6) {
            Button { expanded.toggle() } label: {
                HStack(spacing: 7) {
                    Image(systemName: symbol).foregroundStyle(tint)
                    Text(title).font(.headline)
                    Spacer(minLength: 3)
                    Text(date.formatted(date: Calendar.current.isDateInToday(date) ? .omitted : .abbreviated, time: .shortened))
                        .monospacedDigit().foregroundStyle(.secondary).font(.caption)
                    Image(systemName: expanded ? "chevron.up" : "chevron.down").font(.caption).foregroundStyle(.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            if current {
                Text(review ? guidance : event.audit == nil ? "Run a check to verify this connection." : "No issues found in the latest checks.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            ForEach(changes.prefix(expanded ? changes.count : 2), id: \.self) { change in
                Text(change).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if changes.isEmpty && !current {
                let name = event.reading.name.isEmpty ? "Network" : event.reading.name
                Text(name + (previous == nil ? " · Earliest record" : ""))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !expanded && changes.count > 2 {
                Button("Show \(changes.count - 2) more") { expanded = true }.buttonStyle(.link).font(.callout)
            }
            if current && review {
                Button("View checks", action: showChecks).controlSize(.small)
            }
            if expanded {
                Divider()
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                    detail("Network", event.reading.name)
                    detail("Router", event.reading.router)
                    detail("DHCP", event.reading.offered.joined(separator: ", "))
                    detail("macOS DNS", event.reading.system.joined(separator: ", "))
                    if let audit = event.audit {
                        if let ip = audit.upstream { detail("Upstream",ip + "\n" + (audit.labels[ip] ?? "Unknown provider")) }
                        forChecks(audit)
                    }
                }.font(.callout).textSelection(.enabled)
            }
        }
        .padding(current ? 12 : 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(current ? 0.08 : 0), in: RoundedRectangle(cornerRadius: 11))
        .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(tint.opacity(current ? 0.32 : 0)))
    }

    @ViewBuilder private func forChecks(_ audit: Audit) -> some View {
        detail(".invalid",audit.invalid)
        detail("ipv4only.arpa",audit.fixed)
        if let checks = audit.checks {
            ForEach(checks.dns, id: \.host) { item in detail(item.host,item.result.rawValue) }
            ForEach(checks.tls, id: \.host) { cert in
                detail(cert.host, cert.accepted.map { $0 ? "Accepted" : "Rejected" } ?? "Unavailable")
            }
        }
    }

    private func detail(_ name: String, _ value: String) -> some View {
        GridRow {
            Text(name).foregroundStyle(.secondary)
            Text(value.isEmpty ? "Unavailable" : value).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct NtfySettings: View {
    @ObservedObject var activity: ActivityLog
    // Edits apply on Save, so an unlock can't go to a half-typed topic.
    @State var draft: String

    private func save() {
        guard let url = Ntfy.endpoint(draft) else { return }
        draft = url.absoluteString
        activity.setTopic(draft)
    }

    var body: some View {
        let valid = Ntfy.endpoint(draft) != nil
        TextField("https://ntfy.sh/topic", text: $draft).onSubmit(save)
            .textFieldStyle(.roundedBorder).font(.system(.caption, design: .monospaced)).accessibilityLabel("ntfy topic address")
        HStack {
            if draft != activity.topic {
                Button("Save", action: save).disabled(!valid)
                Button("Revert") { draft = activity.topic }
            } else {
                Button("Copy address") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(activity.topic, forType: .string)
                    // Asks clipboard managers not to keep it.
                    NSPasteboard.general.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                }
                Button("Send test") { activity.testNotification() }.disabled(activity.testResult == "Sending…")
                if let result = activity.testResult { Text(result).foregroundStyle(.secondary) }
            }
        }.controlSize(.small)
        if !valid {
            Text("Enter an https address with one topic name.").font(.callout).foregroundStyle(.orange)
        }
    }
}

private struct ActivityRow: View {
    let event: Activity
    let photo: URL?
    let violet: Color
    @State private var thumbnail: NSImage?

    private var label: (String, String, Color) {
        switch event.kind {
        case .started: ("Lookout started", "eye", .secondary)
        case .stopped: ("Lookout quit", "eye.slash", .orange)
        case .connected: ((event.name ?? "Device") + " connected", "cable.connector", violet)
        case .disconnected: ((event.name ?? "Device") + " disconnected", "cable.connector.slash", .secondary)
        case .woke: ("Display woke", "sun.max", violet)
        case .slept: ("Display went to sleep", "moon", .secondary)
        case .unlocked: ("Mac unlocked", "lock.open", violet)
        case .locked: ("Mac locked", "lock", .secondary)
        case .cleared: ("Activity cleared", "trash", .orange)
        }
    }

    var body: some View {
        let (title, symbol, tint) = label
        let today = Calendar.current.isDateInToday(event.time)
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: symbol).foregroundStyle(tint).frame(width: 20)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fixedSize(horizontal: false, vertical: true)
                ForEach([event.detail, event.photoError, event.notifyError].compactMap { $0 }, id: \.self) { line in
                    Text(line).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
                if let photo {
                    Button { NSWorkspace.shared.open(photo) } label: {
                        ZStack {
                            Color.white.opacity(0.06)
                            if let thumbnail { Image(nsImage: thumbnail).resizable().scaledToFill() }
                        }
                        .frame(width: 112, height: 63).clipShape(RoundedRectangle(cornerRadius: 7))
                    }
                    .buttonStyle(.plain).help("Open photo").accessibilityLabel("Open photo")
                    .task(id: photo) {
                        let image = await Task.detached { () -> CGImage? in
                            guard let source = CGImageSourceCreateWithURL(photo as CFURL, nil) else { return nil }
                            return CGImageSourceCreateThumbnailAtIndex(source, 0, [
                                kCGImageSourceCreateThumbnailFromImageAlways: true,
                                kCGImageSourceCreateThumbnailWithTransform: true,
                                kCGImageSourceThumbnailMaxPixelSize: 224
                            ] as CFDictionary)
                        }.value
                        thumbnail = image.map { NSImage(cgImage: $0, size: .zero) }
                    }
                }
            }
            Spacer(minLength: 3)
            Text(event.time.formatted(date: today ? .omitted : .abbreviated, time: .shortened))
                .monospacedDigit().foregroundStyle(.secondary).font(.caption)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct SectionPicker: View {
    static let height: CGFloat = 35
    @Binding var selection: Int
    let titles: [String]
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovered: Int?

    var body: some View {
        HStack(spacing: 0) {
            ForEach(titles.indices, id: \.self) { i in
                Button { selection = i } label: {
                    Text(titles[i])
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.white.opacity(selection == i || hovered == i ? 1 : 0.67))
                        .frame(maxWidth: .infinity).frame(height: Self.height - 6)
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selection == i ? .isSelected : [])
                .onHover { inside in
                    if inside { hovered = i } else if hovered == i { hovered = nil }
                }
                .background {
                    if hovered == i && selection != i {
                        Capsule().fill(.white.opacity(0.055))
                    }
                }
            }
        }
        // Only animate the horizontal offset. A transaction on the row also
        // interpolates its screen position as the panel changes height.
        .background {
            GeometryReader { proxy in
                let width = proxy.size.width / CGFloat(titles.count)
                Capsule().fill(.white.opacity(0.15))
                    .overlay(Capsule().strokeBorder(.white.opacity(0.10)))
                    .frame(width: width, height: proxy.size.height)
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.18)) { view in
                        view.offset(x: CGFloat(selection) * width)
                    }
                    .allowsHitTesting(false)
            }
        }
        .padding(3)
        .background {
            Color.clear.glassEffect(.regular.tint(.black.opacity(0.20)), in: Capsule())
        }
    }
}
