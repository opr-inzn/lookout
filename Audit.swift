import Foundation

func publicIP(_ s: String) -> Bool {
    guard !local(s) else { return false }
    var a = in_addr(), b = in6_addr()
    if inet_pton(AF_INET,s,&a) == 1 {
        let n = UInt32(bigEndian:a.s_addr)
        return n >> 24 != 0 && n >> 24 < 224 && n >> 22 != 0x191 && n >> 17 != 0x6309 &&
            ![0xc00000,0xc00002,0xc63364,0xcb0071].contains(n >> 8)
    }
    guard inet_pton(AF_INET6,s,&b) == 1 else { return false }
    return withUnsafeBytes(of: b) { p in p[0] & 224 == 32 && !p.starts(with: [32,1,13,184]) }
}

actor Directory {
    static let shared = Directory()
    private let session = URLSession(configuration: .ephemeral, delegate: ProbeDelegate(), delegateQueue: nil)
    var cache = [String:(Date,String)]()

    static func formatLabel(country: String, org: String?, isp: String?) -> String? {
        let cleanCountry = country.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanCountry.isEmpty else { return nil }
        let network = [org, isp]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty } ?? "Unknown network"
        return cleanCountry + " · " + network
    }

    func lookup(_ ip: String) async -> String? {
        guard publicIP(ip), let canonical = canonicalIP(ip) else { return nil }
        if let (date,label) = cache[canonical], date.timeIntervalSinceNow > -86400 { return label }
        struct Info: Decodable {
            struct Network: Decodable { let org: String?; let isp: String? }
            let country: String?
            let connection: Network?
            let success: Bool
            let ip: String?
        }
        guard let encoded = canonical.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: "https://ipwho.is/" + encoded) else { return nil }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
        for attempt in 0..<2 {
            guard !Task.isCancelled else { return nil }
            if let (data, response) = try? await session.data(for: request),
               (response as? HTTPURLResponse)?.statusCode == 200,
               let info = try? JSONDecoder().decode(Info.self, from: data),
               info.success,
               let returnedIP = info.ip, canonicalIP(returnedIP) == canonical,
               let country = info.country,
               let label = Self.formatLabel(country: country, org: info.connection?.org, isp: info.connection?.isp) {
                if cache.count > 256 {
                    cache = cache.filter { $0.value.0.timeIntervalSinceNow > -86400 }
                }
                cache[canonical] = (Date(), label)
                return label
            }
            if attempt == 0 {
                try? await Task.sleep(for: .milliseconds(300))
            }
        }
        return nil
    }
}

struct Audit: Codable, Equatable {
    let date: Date
    let upstream: String?
    let labels: [String:String]
    let invalid: String
    let fixed: String
    var checks: Checks?
    var anomaly: Bool {
        invalid == "Unexpected answer" || fixed == "Unexpected answer" ||
            checks?.rejected == true || checks?.unexpected == true
    }
    var incomplete: Bool {
        invalid == "Inconclusive" || fixed == "Inconclusive" || checks?.incomplete == true
    }
    var title: String {
        if checks?.rejected == true { return "Certificate rejected" }
        if anomaly { return "Possible DNS redirection" }
        if checks?.differs == true { return "Inconsistent DNS answers" }
        if incomplete { return "Insufficient evidence" }
        return checks == nil ? "Both DNS checks passed" : "No anomalies detected"
    }
    var explanation: String? {
        if checks?.rejected == true { return "macOS rejected a certificate. Avoid signing in until you’ve checked the connection." }
        if anomaly { return "An unexpected address can indicate filtering, a captive portal or redirection." }
        if checks?.differs == true { return "A test domain differs from an encrypted DNS response." }
        if incomplete { return "Some results are unavailable. Open Checks for details." }
        return nil
    }
    func changes(from old: Audit) -> [String] {
        var result = [String]()
        if let checks, let before = old.checks {
            result += checks.machine.changes(from: before.machine)
            if checks.machine.proxyEnabled != before.machine.proxyEnabled && !result.contains("Proxies") {
                result.append("Proxies")
            }
            if checks.machine.connection != before.machine.connection {
                result.append("Network identity")
            }
            result += checks.changedRoots(from: before).map { $0 + " trust anchor" }
            let nowDNS = Dictionary(checks.dns.map { ($0.host, $0.result) }, uniquingKeysWith: { _, latest in latest })
            let oldDNS = Dictionary(before.dns.map { ($0.host, $0.result) }, uniquingKeysWith: { _, latest in latest })
            if nowDNS != oldDNS &&
                (checks.differs || before.differs || checks.unexpected || before.unexpected) {
                result.append("DNS comparison")
            }
            let nowTLS = Dictionary(checks.tls.map { ($0.host, $0.accepted) }, uniquingKeysWith: { _, latest in latest })
            let oldTLS = Dictionary(before.tls.map { ($0.host, $0.accepted) }, uniquingKeysWith: { _, latest in latest })
            if nowTLS != oldTLS { result.append("HTTPS validation") }
        }
        if invalid != old.invalid || fixed != old.fixed { result.append("DNS probes") }
        if let a = upstream, let b = old.upstream, let now = labels[a], let prior = old.labels[b], now != prior {
            result.append("Upstream provider or country")
        }
        return result
    }
    static func assess(_ result: String, negative: Bool) -> String {
        let ips = result.split(separator:"\n").compactMap { line -> String? in
            let trimmed = line.drop(while: \.isWhitespace)
            guard !trimmed.hasPrefix(";") else { return nil }
            let fields = trimmed.split(whereSeparator: \.isWhitespace)
            guard fields.count == 5, fields[2] == "IN", fields[3] == "A" else { return nil }
            return String(fields[4])
        }
        if negative {
            if !ips.isEmpty { return "Unexpected answer" }
            return result.contains("status: NXDOMAIN,") ? "NXDOMAIN" : "Inconclusive"
        }
        if ips.contains(where: { !["192.0.0.170","192.0.0.171"].contains($0) }) { return "Unexpected answer" }
        return Set(ips).count == 2 && result.contains("status: NOERROR,") ? "Expected addresses" : "Inconclusive"
    }
    static func parseUpstream(_ who: String) -> String? {
        for rawLine in who.split(separator: "\n") {
            let line = rawLine.drop(while: \.isWhitespace)
            guard !line.hasPrefix(";") else { continue }
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 5, fields[2] == "IN", fields[3] == "TXT" else { continue }
            var tokens = [String]()
            var inside = false
            var current = ""
            for ch in line {
                if ch == "\"" {
                    if inside { tokens.append(current); current = "" }
                    inside.toggle()
                } else if inside {
                    current.append(ch)
                }
            }
            if tokens.count >= 2, tokens[0] == "ns", publicIP(tokens[1]), let ip = canonicalIP(tokens[1]) {
                return ip
            }
        }
        return nil
    }
    static func query(_ domain: String,_ type: String = "A") async -> String {
        await command("dig","+time=2","+tries=1","+noall","+comments","+answer",domain,type)
    }
    static func run(_ r: Reading) async -> Audit {
        async let checks = Checks.run(r)
        async let negative = query(UUID().uuidString + ".invalid.")
        async let known = query("ipv4only.arpa.")
        async let who = query("whoami.ds.akahelp.net.","TXT")
        let ip = parseUpstream(await who)
        var labels = [String:String]()
        let addresses = Array(Set(([ip].compactMap { $0 } + r.all).filter(publicIP)))
        await withTaskGroup(of:(String,String?).self) { group in
            for address in addresses.prefix(12) {
                group.addTask { (address,await Directory.shared.lookup(address)) }
            }
            for await (key,value) in group { labels[key] = value }
        }
        return await Audit(date:Date(),upstream:ip,labels:labels,invalid:assess(negative,negative:true),fixed:assess(known,negative:false),checks:checks)
    }
}

struct Event: Codable, Equatable {
    let time: Date
    let reading: Reading
    var audit: Audit?
    var changes: [String]?
}

struct WatchState {
    let history: [Event]
    let reference: Event?
    let reviewed: Date?
    let checked: Date?

    var current: Reading? { checked == nil ? nil : history.first?.reading }
    var audit: Audit? { history.first?.audit }
    var differences: [String] {
        guard let reference, let prior = reference.audit, let audit, let current else { return [] }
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
    var showsWarningIcon: Bool {
        warning || !differences.isEmpty || audit?.incomplete == true
    }
    var canAcknowledge: Bool {
        needsReview && audit != nil && audit?.explanation == nil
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
}
