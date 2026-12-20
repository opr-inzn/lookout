import ServiceManagement
import SwiftUI
import Network

struct Event: Codable {
    let time: Date
    let reading: Reading
    var audit: Audit?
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
    var current: Reading? { checked == nil ? nil : history.first?.reading }
    var audit: Audit? { history.first?.audit }
    var warning: Bool {
        guard let r = current else { return false }
        return audit?.anomaly == true || reviewed != history.first?.time && (history.count > 1 || r.external || r.system.isEmpty || Set(r.system) != Set(r.offered))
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
        monitor.pathUpdateHandler = { [weak self] _ in Task { @MainActor in self?.refresh() } }
        monitor.start(queue: DispatchQueue(label: "path"))
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        refresh()
    }
    func refresh(force: Bool = false) {
        guard !busy else { return }
        busy = true
        Task {
            let (reading, address, strength) = await Task.detached { Reading.scan() }.value
            let changed = history.first?.reading != reading
            let probe = changed || force || checked == nil || (audit?.date.timeIntervalSinceNow ?? -999) < -300
            if changed {
                history = [Event(time: Date(), reading: reading)] + history.prefix(49)
                save()
            }
            ip = address
            signal = strength
            checked = Date()
            if probe {
                let report = await Audit.run(reading)
                if let old = audit, old.anomaly != report.anomaly ||
                    (old.upstream.flatMap { old.labels[$0] } != report.upstream.flatMap { report.labels[$0] } &&
                     old.upstream != nil && report.upstream != nil && !old.labels.isEmpty && !report.labels.isEmpty) {
                    history = [Event(time: Date(),reading: reading)] + history.prefix(49)
                }
                history[0].audit = report
                save()
            }
            busy = false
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
                ForEach(["DNS", "Connection", "History"].indices, id: \.self) { i in
                    Button { tab = i } label: {
                        Text(["DNS", "Connection", "History"][i])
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
                    let accent: Color = watch.audit?.anomaly == true ? .red : watch.warning || watch.audit?.incomplete == true ? .orange : .mint
                    HStack(alignment: .top,spacing: 11) {
                        Image(systemName: watch.warning || watch.audit?.incomplete == true ? "exclamationmark.circle" : watch.audit == nil ? "clock" : "checkmark.circle.fill").foregroundStyle(accent).font(.title2)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(watch.audit?.title ?? "Checking DNS…").font(.headline)
                            Text(watch.audit?.anomaly == true ? "Unexpected DNS answers. A captive portal or filtering could also cause this. Check Connection." : (watch.warning && watch.history.count > 1 ? "Configuration changed · " : "") + r.title)
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false,vertical: true)
                            if watch.warning && watch.audit?.anomaly != true {
                                HStack {
                                    Button("Mark reviewed") { watch.acknowledge() }
                                    if watch.history.count > 1 { Button("Compare") { tab = 2 } }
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
                        Button("Clear…") { confirm = true }.disabled(watch.history.count < 2)
                            .alert("Clear previous configurations?",isPresented: $confirm) {
                                Button("Clear",role: .destructive) { watch.history = Array(watch.history.prefix(1)); watch.save() }
                                Button("Cancel",role: .cancel) {}
                            }
                    }.font(.callout)
                }
            } else { ProgressView().controlSize(.small) }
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
