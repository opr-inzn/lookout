import ServiceManagement
import SwiftUI
import Network

struct Event: Codable {
    let time: Date
    let reading: Reading
    var audit: Audit?
    var changes: [String]?
}

@MainActor final class Watch: ObservableObject {
    @Published var history = (try? JSONDecoder().decode([Event].self, from: UserDefaults.standard.data(forKey: "events") ?? Data())) ?? []
    @Published var reviewed = UserDefaults.standard.object(forKey: "review") as? Date
    @Published var checked: Date?
    @Published var busy = false
    @Published var ip = ""
    @Published var signal = 0
    private let monitor = NWPathMonitor()
    private var timer: Timer?
    private var pathChanged = false
    var current: Reading? { checked == nil ? nil : history.first?.reading }
    var audit: Audit? { history.first?.audit }
    @Published var reference = (try? JSONDecoder().decode(Event.self, from: UserDefaults.standard.data(forKey: "reference") ?? Data()))
    var differences: [String] {
        guard let reference, let prior = reference.audit, let audit else { return [] }
        var changes = audit.changes(from: prior)
        if current != reference.reading { changes.insert("Wi-Fi or DNS settings", at: 0) }
        return changes
    }
    var needsReview: Bool {
        guard let r = current else { return false }
        return reviewed != history.first?.time &&
            (history.count > 1 || r.external || r.system.isEmpty || Set(r.system) != Set(r.offered)
             || audit?.checks?.machine.proxyEnabled == true || !differences.isEmpty)
    }
    var warning: Bool {
        needsReview || audit?.anomaly == true || audit?.checks?.differs == true || audit?.incomplete == true
    }
    var headline: String {
        guard let audit else { return "Checking connection…" }
        if audit.explanation != nil { return audit.title }
        if needsReview { return "Configuration to review" }
        if !differences.isEmpty { return "Different from reference" }
        return audit.title
    }
    var message: String {
        if let reason = audit?.explanation { return reason }
        if !differences.isEmpty { return "Since reference · " + differences.joined(separator: ", ") }
        if needsReview, let changes = history.first?.changes, !changes.isEmpty {
            return "Changed · " + changes.joined(separator: ", ")
        }
        return current?.title ?? ""
    }
    func setReference(_ event: Event?) {
        reference = event
        if let event {
            UserDefaults.standard.set(try? JSONEncoder().encode(event), forKey: "reference")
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
            guard let self else { return }
            if self.busy { self.pathChanged = true } else { self.refresh(force: true) }
        } }
        monitor.start(queue: DispatchQueue(label: "path"))
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }
    func refresh(force: Bool = false) {
        guard !busy else { return }
        busy = true
        Task {
            let (reading, address, strength) = await Task.detached { Reading.scan() }.value
            let changed = history.first?.reading != reading
            let probe = changed || force || checked == nil || (audit?.date.timeIntervalSinceNow ?? -999) < -300
            if probe {
                let report = await Audit.run(reading)
                let finalReading = await Task.detached { Reading.scan().0 }.value
                if finalReading != reading { pathChanged = true }
                // A network switch can split one set of probes across two paths.
                if !pathChanged {
                    var changes = audit.map { report.changes(from: $0) } ?? []
                    if changed && !history.isEmpty { changes.insert("Wi-Fi or DNS settings", at: 0) }
                    if changed || !changes.isEmpty {
                        let event = Event(time: Date(), reading: reading, audit: report,
                                          changes: changes.isEmpty ? nil : changes)
                        history = [event] + history.prefix(49)
                    } else {
                        history[0].audit = report
                    }
                    save()
                }
            }
            if !pathChanged {
                ip = address
                signal = strength
                checked = Date()
            }
            busy = false
            if pathChanged {
                checked = nil
                pathChanged = false
                refresh(force: true)
            }
        }
    }
    func save() { UserDefaults.standard.set(try? JSONEncoder().encode(history), forKey: "events") }
    func acknowledge() {
        reviewed = history.first?.time
        UserDefaults.standard.set(reviewed, forKey: "review")
    }
}

@main struct Lookout: App {
    @StateObject private var watch = Watch()
    var body: some Scene {
        MenuBarExtra {
            Panel(watch: watch)
        } label: {
            Image(nsImage: watch.warning ? MenuIcon.warning : MenuIcon.normal)
                .accessibilityLabel(watch.warning ? "Lookout – Review DNS" : "Lookout")
        }.menuBarExtraStyle(.window)
    }
}

struct Panel: View {
    @ObservedObject var watch: Watch
    @State private var tab = 0
    @State private var copied = ""
    @State private var historyHeight: CGFloat = 264
    @State private var confirm = false
    @State private var pendingReference: Event?
    private let tabs = ["DNS", "Checks", "Connection", "History"]
    let violet = Color(red: 0.63, green: 0.62, blue: 1)
    var body: some View {
        VStack(spacing: 13) {
            HStack(spacing: 6) {
                Image(nsImage: MenuIcon.normal).renderingMode(.template).resizable().frame(width: 25, height: 22.5)
                    .foregroundStyle(violet)
                Text("Lookout").font(.system(size: 17,weight: .semibold))
                Spacer()
                if let r = watch.current {
                    Text([r.name,r.device].filter { !$0.isEmpty }.joined(separator: " · ")).lineLimit(1).foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 2) {
                ForEach(tabs.indices, id: \.self) { i in
                    Button { tab = i } label: {
                        Text(tabs[i])
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(tab == i ? Color.white : Color.secondary)
                            .frame(maxWidth: .infinity).frame(height: 27)
                            .background(.white.opacity(tab == i ? 0.11 : 0), in: RoundedRectangle(cornerRadius: 7))
                            .contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityAddTraits(tab == i ? .isSelected : [])
                }
            }.padding(3).background(.black.opacity(0.20), in: RoundedRectangle(cornerRadius: 10))
            if let r = watch.current {
                if tab == 0 {
                    let accent: Color = watch.audit?.anomaly == true ? .red : watch.warning || !watch.differences.isEmpty ? .orange : watch.audit == nil ? .secondary : .mint
                    HStack(alignment: .top,spacing: 11) {
                        Image(systemName: watch.warning || watch.audit?.incomplete == true ? "exclamationmark.circle" : watch.audit == nil ? "clock" : "checkmark.circle.fill").foregroundStyle(accent).font(.title2)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(watch.headline).font(.headline)
                            Text(watch.message)
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false,vertical: true)
                            if watch.needsReview && watch.audit?.anomaly == false && watch.audit?.checks?.differs != true {
                                HStack {
                                    Button("Mark reviewed") { watch.acknowledge() }
                                    if watch.history.count > 1 { Button("Compare") { tab = 3 } }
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
                        ScrollView {
                            VStack(spacing: 0) {
                                ForEach(r.all, id: \.self) { ip in
                                    let sources = [ip == r.router ? "Router" : local(ip) ? "Local" : "External",
                                                   r.offered.contains(ip) ? "Wi-Fi DHCP" : "",
                                                   r.system.contains(ip) ? "macOS" : ""]
                                    resolver(ip == r.router ? "wifi.router" : "server.rack",
                                             sources.filter { !$0.isEmpty }.joined(separator: " · "),
                                             ip, watch.audit, local(ip) ? violet : .orange)
                                    if ip != r.all.last { Divider().padding(.leading, 35) }
                                }
                            }
                        }.frame(height: min(194, r.all.reduce(CGFloat.zero) { $0 + (publicIP($1) ? 78 : 60) }))
                    }
                    Text("Akamai samples one DNS path. IPwho.is estimates location. Passing checks can’t rule out compromise.").font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity,alignment: .leading).fixedSize(horizontal: false,vertical: true)
                } else if tab == 1 {
                    checksPanel
                } else if tab == 2 {
                    ScrollView {
                        VStack(spacing: 12) {
                            if let a = watch.audit {
                                row("DNS checks",a.date.formatted(date:.omitted,time:.standard))
                                row("Random .invalid",a.invalid)
                                row("ipv4only.arpa",a.fixed)
                                Divider()
                            }
                            row("Wi-Fi IPv4",watch.ip)
                            row("Signal",watch.signal < 0 ? "\(watch.signal) dBm" : "")
                            row("DHCP router",r.router)
                            Divider()
                            row("Wi-Fi DHCP DNS",r.offered.joined(separator: "\n"))
                            row("macOS DNS",r.system.joined(separator: "\n"))
                        }.padding(4)
                    }.frame(height: min(300, 240 + 17 * CGFloat(max(0, r.system.count - 1) + max(0, r.offered.count - 1))))
                } else {
                    ScrollView {
                        historyRows
                            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height in
                                historyHeight = min(264, ceil(height))
                            }
                    }
                    .frame(height: historyHeight)
                    .scrollBounceBehavior(.basedOnSize)
                    HStack {
                        Text("Up to 50 configurations on this Mac").foregroundStyle(.secondary)
                        Spacer()
                        Button("Clear…") { confirm = true }.disabled(watch.history.count < 2 || watch.busy)
                            .alert("Clear previous configurations?",isPresented: $confirm) {
                                Button("Clear",role: .destructive) { watch.history = Array(watch.history.prefix(1)); watch.save() }
                                Button("Cancel",role: .cancel) {}
                            }
                    }.font(.callout)
                }
            } else {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Checking connection…").foregroundStyle(.secondary)
                }.frame(height: 90)
            }
            Divider()
            HStack {
                Button { watch.refresh(force:true); copied = "" } label: { Image(systemName: "arrow.clockwise") }.disabled(watch.busy).help("Refresh DNS checks").accessibilityLabel("Refresh DNS checks")
                if watch.busy { Text("Checking…").foregroundStyle(.secondary) } else if let date = watch.audit?.date { Text(date,style: .time).foregroundStyle(.secondary).monospacedDigit() }
                Spacer()
                Toggle("Open at Login", isOn: Binding(get: { watch.login == .enabled }, set: watch.setLogin))
                    .toggleStyle(.switch).tint(violet)
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
            }.controlSize(.small)
            if watch.login == .requiresApproval {
                Button("Allow Lookout in Login Items…") { SMAppService.openSystemSettingsLoginItems() }
            } else if let message = watch.loginError {
                Text(message).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(16).frame(width: 394).background(Color(red: 0.12,green: 0.12,blue: 0.135)).preferredColorScheme(.dark)
        .onAppear { watch.login = SMAppService.mainApp.status; watch.refresh(); copied = "" }
    }
    private var historyRows: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(watch.history,id: \.time) { e in
                HStack {
                    Circle().fill(e.audit?.anomaly == true ? Color.red : violet).frame(width: 7, height: 7)
                    Text(e.reading.name).bold()
                    Spacer()
                    Text(e.time.formatted(date: .abbreviated,time: .standard)).foregroundStyle(.secondary)
                }
                if let a = e.audit {
                    row("Checks",a.title)
                    if let changes = e.changes { row("Changed", changes.joined(separator: ", ")) }
                    if let ip = a.upstream { row("Upstream",ip + "\n" + (a.labels[ip] ?? "Unknown")) }
                }
                row("Router",e.reading.router)
                row("Wi-Fi DHCP",e.reading.offered.joined(separator: ", "))
                row("macOS",e.reading.system.joined(separator: ", "))
                Divider()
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
                if publicIP(ip), let url = URL(string: "https://stat.ripe.net/app/launchpad/" + ip) {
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
            ScrollView {
                VStack(alignment: .leading, spacing: 11) {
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
                                    .foregroundStyle(item.result == .unexpected || item.result == .different ? Color.orange : .secondary)
                            }
                        }
                    }
                    Text("Google and Cloudflare use encrypted DNS. Regional routing can change Apple’s addresses.")
                        .font(.callout).foregroundStyle(.secondary)
                    Divider()
                    section("HTTPS certificates")
                    ForEach(checks.tls, id: \.host) { cert in
                        DisclosureGroup {
                            row("Trust anchor", cert.name ?? "")
                            Text(cert.anchor ?? "Unavailable").font(.system(.caption,design:.monospaced))
                                .textSelection(.enabled).foregroundStyle(.secondary)
                        } label: {
                            row(cert.host, cert.accepted.map { $0 ? "Accepted" : "Rejected" } ?? "")
                        }
                    }
                    Divider()
                    section("Reference")
                    if let saved = watch.reference, let baseline = saved.audit?.checks {
                        Text(saved.reading.name + " · " + (saved.audit?.date ?? saved.time).formatted())
                        Text(watch.differences.isEmpty ? "No differences observed" : watch.differences.joined(separator: ", "))
                            .foregroundStyle(watch.differences.isEmpty ? Color.secondary : .orange)
                        let changed = checks.machine.changes(from: baseline.machine)
                        if let prior = baseline.machine.connection, let now = checks.machine.connection,
                           prior != now, !changed.isEmpty {
                            Text("Mac settings and the gateway both differ from the reference.").foregroundStyle(.orange)
                        }
                    } else {
                        Text("Save a comparison point on a network you trust. Lookout keeps it on this Mac until you replace or remove it.")
                            .foregroundStyle(.secondary)
                    }
                    HStack {
                        Button(watch.reference == nil ? "Save reference…" : "Replace reference…") { pendingReference = watch.history.first }
                            .disabled(watch.busy || report.anomaly || report.incomplete || checks.differs)
                            .alert("Use the current settings as a reference?", isPresented: Binding(get: { pendingReference != nil }, set: { if !$0 { pendingReference = nil } }), presenting: pendingReference) { snapshot in
                                Button("Save") { watch.setReference(snapshot) }
                                Button("Cancel", role: .cancel) {}
                            } message: { _ in Text("Only save a connection you trust. Future checks compare DNS, the gateway, certificate anchors and Mac settings with this snapshot.") }
                        if watch.reference != nil { Button("Remove") { watch.setReference(nil) } }
                    }.controlSize(.small)
                    Divider()
                    section("Mac settings")
                    let previous = watch.reference ?? watch.history.dropFirst().first
                    let state = checks.machine
                    row("Gateway ID",state.connection.map { String($0.prefix(10)) } ?? "")
                    forSettings(state, previous?.audit?.checks?.machine)
                    Text("Only fingerprints are stored for trust settings, proxies, profiles and enrollment. A gateway ID can change or be imitated.")
                        .font(.callout).foregroundStyle(.secondary)
                }.padding(.horizontal, 3).padding(.vertical, 4)
            }.frame(height: 340)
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
