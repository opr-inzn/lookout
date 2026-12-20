import Foundation
import CoreWLAN

func command(_ name: String, _ args: String...) -> String {
    let p = Process(), pipe = Pipe()
    p.executableURL = URL(fileURLWithPath: ["dig","profiles","dscacheutil"].contains(name) ? "/usr/bin/" + name : "/usr/sbin/" + name)
    p.arguments = args
    p.standardOutput = pipe
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return "" }
    let timeout = DispatchWorkItem { if p.isRunning { p.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: timeout)
    defer { timeout.cancel() }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return p.terminationStatus == 0 ? String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) : ""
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
        if offered.isEmpty { return "Wi-Fi DNS unavailable" }
        if Set(system) != Set(offered) { return "DNS lists differ" }
        return system == [router] ? "Router handles DNS" : "DNS lists match"
    }
    var detail: String {
        if system.isEmpty { return "Check your connection and refresh." }
        if external { return "Review unfamiliar addresses. VPNs and custom DNS can also appear here." }
        if offered.isEmpty { return "No IPv4 DNS offer was visible on Wi-Fi." }
        if Set(system) != Set(offered) { return "macOS can include VPN and interface-specific resolvers." }
        return "Upstream resolvers behind local addresses aren’t visible here."
    }
    static func parse(_ packet: String, _ dns: String, _ name: String = "Wi-Fi", _ device: String = "en0") -> Reading {
        func option(_ key: String) -> [String] {
            guard let line = packet.split(separator: "\n").first(where: { $0.hasPrefix(key + " ") }),
                  let values = line.split(separator: "{").last else { return [] }
            return values.split { ", }".contains($0) }.map(String.init)
        }
        var servers = [String]()
        for line in dns.split(separator: "\n") {
            let parts = line.split(whereSeparator: \.isWhitespace)
            if parts.first?.hasPrefix("nameserver[") == true, parts.count == 3 {
                let ip = String(parts[2])
                if !servers.contains(ip) { servers.append(ip) }
            }
        }
        return Reading(name: name, device: device, router: option("router").first ?? "", offered: option("domain_name_server"), system: servers)
    }
    static func scan() -> (Reading, String, Int) {
        let wifi = CWWiFiClient.shared().interface()
        let device = wifi?.interfaceName ?? ""
        let packet = device.isEmpty ? "" : command("ipconfig","getpacket",device)
        let ip = device.isEmpty ? "" : command("ipconfig","getifaddr",device)
        return (parse(packet, command("scutil","--dns"), wifi?.ssid() ?? "Wi-Fi", device), ip, wifi?.rssiValue() ?? 0)
    }
}
