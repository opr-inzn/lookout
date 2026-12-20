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
            Image(systemName: watch.warning ? "exclamationmark.triangle.fill" : "wifi.circle")
                .accessibilityLabel(watch.warning ? "Lookout – Review DNS" : "Lookout")
        }.menuBarExtraStyle(.window)
    }
}

struct Panel: View {
    @ObservedObject var watch: Watch
    @State private var tab = 0
    @State private var copied = ""
    @State private var confirm = false
    let violet = Color(red: 0.63, green: 0.62, blue: 1)
    var body: some View {
        VStack(spacing: 15) {
            HStack(spacing: 9) {
                Image(systemName: "wifi").font(.system(size: 15, weight: .bold))
                    .foregroundStyle(.black).frame(width: 28,height: 28).background(violet,in: RoundedRectangle(cornerRadius: 8))
                Text("Lookout").font(.system(size: 17,weight: .bold))
                Spacer()
                if let r = watch.current {
                    Text([r.name,r.device].filter { !$0.isEmpty }.joined(separator: " · ")).lineLimit(1).foregroundStyle(.secondary)
                }
            }
            Picker("",selection: $tab) {
                Text("DNS").tag(0)
                Text("Connection").tag(1)
                Text("History").tag(2)
            }.labelsHidden().pickerStyle(.segmented)
            if let r = watch.current {
                if tab == 0 {
                    let accent: Color = watch.audit?.anomaly == true ? .red : watch.warning || watch.audit?.incomplete == true ? .orange : .mint
                    HStack(alignment: .top,spacing: 11) {
                        Image(systemName: watch.warning ? "exclamationmark.triangle" : "network").foregroundStyle(accent).font(.title2)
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
                    }.padding(13).background(accent.opacity(0.08),in: RoundedRectangle(cornerRadius: 11))
                        .overlay(RoundedRectangle(cornerRadius: 11).stroke(accent.opacity(0.32)))
                    if let a = watch.audit {
                        HStack(spacing: 12) {
                            Image(systemName: "globe.europe.africa").font(.title2).foregroundStyle(violet).frame(width: 24)
                            VStack(alignment: .leading,spacing: 4) {
                                Text("Observed upstream").font(.callout).foregroundStyle(.secondary)
                                if let ip = a.upstream {
                                    Text(a.labels[ip] ?? "Location unavailable").font(.headline).fixedSize(horizontal:false,vertical:true)
                                    Text(ip).font(.system(.callout, design:.monospaced)).textSelection(.enabled)
                                } else { Text("Unavailable") }
                            }
                            Spacer()
                        }
                        Divider()
                    }
                    if !r.all.isEmpty {
                        ScrollView {
                            VStack(spacing: 0) {
                                ForEach(r.all,id: \.self) { ip in
                                    HStack(spacing: 12) {
                                        Image(systemName: ip == r.router ? "wifi.router" : "server.rack")
                                            .foregroundStyle(local(ip) ? violet : .orange).font(.title2).frame(width: 24)
                                        VStack(alignment: .leading,spacing: 4) {
                                            Text(ip).font(.system(size: 14,weight: .medium,design: .monospaced)).textSelection(.enabled).lineLimit(1).minimumScaleFactor(0.65)
                                            if publicIP(ip) {
                                                Text(watch.audit?.labels[ip] ?? (watch.busy ? "Looking up…" : "Location unavailable")).font(.callout).lineLimit(1).help(watch.audit?.labels[ip] ?? "")
                                            }
                                            Text([ip == r.router ? "Router" : local(ip) ? "Local" : "External",r.offered.contains(ip) ? "Wi-Fi DHCP" : "",r.system.contains(ip) ? "macOS" : ""].filter { !$0.isEmpty }.joined(separator: " · ")).foregroundStyle(.secondary).font(.callout)
                                        }
                                        Spacer(minLength: 0)
                                        Button {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(ip,forType: .string)
                                            copied = ip
                                        } label: { Image(systemName: copied == ip ? "checkmark" : "doc.on.doc") }.help("Copy address")
                                        if publicIP(ip), let url = URL(string: "https://stat.ripe.net/app/launchpad/" + ip) {
                                            Link(destination: url) {
                                                Image(systemName: "arrow.up.right.square")
                                            }.help("Look up this IP at RIPEstat in your browser")
                                        }
                                    }.frame(height: 74)
                                    if ip != r.all.last { Divider() }
                                }
                            }
                        }.frame(height: CGFloat(min(3,r.all.count))*75)
                    }
                    Text("Akamai samples one DNS path. IPwho.is estimates location from public IPs. Passing checks can’t rule out compromise.").font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity,alignment: .leading).fixedSize(horizontal: false,vertical: true)
                } else if tab == 1 {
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
                    }.padding(4).frame(maxHeight: 320)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 10) {
                            ForEach(watch.history,id: \.time) { e in
                                HStack {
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
                    }.frame(height: 260)
                    HStack {
                        Text("Last 50 configurations · On this Mac").foregroundStyle(.secondary)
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
                Button { watch.refresh(force:true); copied = "" } label: { Label("Refresh",systemImage: "arrow.clockwise") }.disabled(watch.busy)
                if let date = watch.checked { Text(date,style: .time).foregroundStyle(.secondary).monospacedDigit() }
                Spacer()
                Toggle("Open at Login", isOn: Binding(get: { watch.login == .enabled }, set: watch.setLogin))
                    .toggleStyle(.checkbox)
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
            }.controlSize(.small)
            if watch.login == .requiresApproval {
                Button("Allow Lookout in Login Items…") { SMAppService.openSystemSettingsLoginItems() }
            } else if let message = watch.loginError {
                Text(message).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(16).frame(width: 386).background(Color(red: 0.12,green: 0.12,blue: 0.135)).preferredColorScheme(.dark)
        .onAppear { watch.login = SMAppService.mainApp.status; watch.refresh(); copied = "" }
    }
    func row(_ label: String,_ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value.isEmpty ? "Unavailable" : value).monospacedDigit().multilineTextAlignment(.trailing).textSelection(.enabled)
        }
    }
}
