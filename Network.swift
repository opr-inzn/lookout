import Foundation
import CoreWLAN
import SystemConfiguration

private let commandQueue = DispatchQueue(label: "local.inzn.Lookout.command", qos: .utility, attributes: .concurrent)

private final class CommandState: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var cancelled = false
    private var timedOut = false

    func attach(_ process: Process) -> Bool {
        lock.withLock {
            if cancelled { return false }
            self.process = process
            return true
        }
    }

    func detach() {
        lock.withLock { process = nil }
    }

    func terminateIfAborted() {
        let proc: Process? = lock.withLock {
            (cancelled || timedOut) ? process : nil
        }
        Self.terminate(proc)
    }

    func abort(timeout: Bool) {
        let proc: Process? = lock.withLock {
            if timeout { timedOut = true } else { cancelled = true }
            return process
        }
        Self.terminate(proc)
    }

    private static func terminate(_ proc: Process?) {
        guard let proc, proc.isRunning else { return }
        let pid = proc.processIdentifier
        proc.terminate()
        commandQueue.asyncAfter(deadline: .now() + 0.5) {
            if proc.isRunning, pid > 0 { kill(pid, SIGKILL) }
        }
    }

    var aborted: Bool { lock.withLock { cancelled || timedOut } }
}

func command(_ name: String, _ args: String...) async -> String {
    let state = CommandState()
    return await withTaskCancellationHandler {
        await withCheckedContinuation { continuation in
            commandQueue.async {
                let p = Process(), pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: ["dig", "profiles", "dscacheutil"].contains(name) ? "/usr/bin/" + name : "/usr/sbin/" + name)
                p.arguments = args
                p.standardInput = FileHandle.nullDevice
                p.standardOutput = pipe
                p.standardError = FileHandle.nullDevice
                guard state.attach(p) else {
                    continuation.resume(returning: "")
                    return
                }
                do {
                    try p.run()
                } catch {
                    state.detach()
                    continuation.resume(returning: "")
                    return
                }
                state.terminateIfAborted()
                let timeout = DispatchWorkItem { state.abort(timeout: true) }
                commandQueue.asyncAfter(deadline: .now() + 10, execute: timeout)
                let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
                p.waitUntilExit()
                timeout.cancel()
                state.detach()
                let ok = !state.aborted && p.terminationReason == .exit && p.terminationStatus == 0
                let output = ok ? String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) : ""
                continuation.resume(returning: output)
            }
        }
    } onCancel: {
        state.abort(timeout: false)
    }
}

func canonicalIP(_ address: String) -> String? {
    let ip = String(address.prefix { $0 != "%" })
    var v4 = in_addr(), v6 = in6_addr()
    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    if inet_pton(AF_INET, ip, &v4) == 1, inet_ntop(AF_INET, &v4, &buf, socklen_t(buf.count)) != nil {
        return String(decoding: buf.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
    if inet_pton(AF_INET6, ip, &v6) == 1, inet_ntop(AF_INET6, &v6, &buf, socklen_t(buf.count)) != nil {
        return String(decoding: buf.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
    return nil
}

func isIP(_ address: String) -> Bool {
    canonicalIP(address) != nil
}

func local(_ address: String) -> Bool {
    var v4 = in_addr(), v6 = in6_addr()
    let ip = String(address.prefix { $0 != "%" })
    if inet_pton(AF_INET, ip, &v4) == 1 {
        let n = UInt32(bigEndian: v4.s_addr)
        return [10,127].contains(n >> 24) || n >> 20 == 0xac1 || [0xc0a8,0xa9fe].contains(n >> 16)
    }
    guard inet_pton(AF_INET6, ip, &v6) == 1 else { return false }
    return withUnsafeBytes(of: v6) { b in
        b[0] & 254 == 252 || (b[0] == 254 && b[1] & 192 == 128) || (b.prefix(15).allSatisfy { $0 == 0 } && b[15] == 1)
    }
}

private func primaryIPv4State() -> (interface: String, router: String)? {
    guard let store = SCDynamicStoreCreate(nil, "Lookout" as CFString, nil, nil),
          let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
          let iface = dict["PrimaryInterface"] as? String, !iface.isEmpty else { return nil }
    return (iface, dict["Router"] as? String ?? "")
}

private func interfaceLabel(_ bsdName: String) -> String {
    if let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] {
        for iface in all where (SCNetworkInterfaceGetBSDName(iface) as String?) == bsdName {
            if let display = SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?, !display.isEmpty {
                return display
            }
        }
    }
    return "Network"
}

struct Reading: Codable, Equatable {
    var name: String
    var device: String
    var router: String
    var offered: [String]
    var system: [String]
    var all: [String] {
        (system + offered).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }
    var external: Bool { all.contains { !local($0) } }
    var title: String {
        if system.isEmpty { return "No system DNS visible" }
        if external { return "External DNS listed" }
        if offered.isEmpty { return "DHCP DNS unavailable" }
        if Set(system) != Set(offered) { return "DNS lists differ" }
        return system == [router] ? "Router handles DNS" : "DNS lists match"
    }
    static func parse(_ packet: String, _ dns: String, _ name: String = "Wi-Fi", _ device: String = "en0", fallbackRouter: String = "") -> Reading {
        func option(_ key: String) -> [String] {
            guard let line = packet.split(separator: "\n").first(where: { $0.hasPrefix(key + " ") }),
                  let colon = line.firstIndex(of: ":") else { return [] }
            let values = line[line.index(after: colon)...]
            return values.split { ", {} \t".contains($0) }.map(String.init).filter(isIP)
        }
        var servers = [String]()
        var blockServers = [String]()
        var blockUnreachable = false
        func flushBlock() {
            if !blockUnreachable {
                for ip in blockServers where !servers.contains(ip) { servers.append(ip) }
            }
            blockServers.removeAll()
            blockUnreachable = false
        }
        for rawLine in dns.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("DNS configuration (for scoped queries)") { break }
            if trimmed.hasPrefix("resolver #") {
                flushBlock()
                continue
            }
            if trimmed.hasPrefix("reach") && trimmed.contains("Not Reachable") {
                blockUnreachable = true
                continue
            }
            let parts = trimmed.split(whereSeparator: \.isWhitespace)
            if parts.first?.hasPrefix("nameserver[") == true, parts.count == 3, parts[1] == ":" {
                let ip = String(parts[2])
                if isIP(ip) { blockServers.append(ip) }
            }
        }
        flushBlock()
        let router = option("router").first ?? (isIP(fallbackRouter) ? fallbackRouter : "")
        return Reading(name: name, device: device, router: router, offered: option("domain_name_server"), system: servers)
    }
    static func scan() async -> (Reading, String, Int) {
        let wifi = CWWiFiClient.shared().interface()
        let wifiDevice = wifi?.interfaceName ?? ""
        let wifiIP = wifiDevice.isEmpty ? "" : await command("ipconfig", "getifaddr", wifiDevice)
        let primary = primaryIPv4State()
        let useWiFi = !wifiDevice.isEmpty && (!wifiIP.isEmpty || primary == nil || primary?.interface == wifiDevice)
        let device = useWiFi ? wifiDevice : (primary?.interface ?? wifiDevice)
        let name = useWiFi ? (wifi?.ssid().map(singleLine) ?? "Wi-Fi") : interfaceLabel(device)
        let signal = useWiFi ? (wifi?.rssiValue() ?? 0) : 0
        async let packet = device.isEmpty ? "" : command("ipconfig", "getpacket", device)
        async let ip = useWiFi ? wifiIP : (device.isEmpty ? "" : command("ipconfig", "getifaddr", device))
        async let dns = command("scutil", "--dns")
        let fallbackRouter = (primary?.interface == device) ? (primary?.router ?? "") : ""
        return await (parse(packet, dns, name, device, fallbackRouter: fallbackRouter), ip, signal)
    }
}
