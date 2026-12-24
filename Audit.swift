import Foundation

/// Text from devices and networks is untrusted, so keep it short and on one line.
func singleLine(_ text: String) -> String {
    let visible = text.unicodeScalars.filter {
        !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
    }
    let trimmed = String(String.UnicodeScalarView(visible)).trimmingCharacters(in: .whitespaces)
    // Counts scalars, because a single character can carry any number of combining marks.
    return String(String.UnicodeScalarView(trimmed.unicodeScalars.prefix(80)))
}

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
    private let session = URLSession(configuration: .brief, delegate: ProbeDelegate(), delegateQueue: nil)
    var cache = [String:(Date,String)]()

    static func formatLabel(country: String, org: String?, isp: String?) -> String? {
        let cleanCountry = singleLine(country)
        guard !cleanCountry.isEmpty else { return nil }
        let network = [org, isp]
            .compactMap { $0.map(singleLine) }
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
                if cache.count >= 256 {
                    cache = cache.filter { $0.value.0.timeIntervalSinceNow > -86400 }
                    if cache.count >= 256, let oldest = cache.min(by: { $0.value.0 < $1.value.0 })?.key {
                        cache.removeValue(forKey: oldest)
                    }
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
    var missingChecks: [String] {
        var items = [String]()
        if invalid == "Inconclusive" { items.append("DNS for a nonexistent domain") }
        if fixed == "Inconclusive" { items.append("DNS for ipv4only.arpa") }
        if let checks {
            for test in checks.dns where test.result == .unknown {
                var sources = [String]()
                if test.system.compactMap(canonicalIP).isEmpty { sources.append("macOS") }
                if test.google.compactMap(canonicalIP).isEmpty { sources.append("Google") }
                if test.cloudflare.compactMap(canonicalIP).isEmpty { sources.append("Cloudflare") }
                let detail = sources.isEmpty ? "" : " (" + sources.joined(separator: ", ") + ")"
                items.append("DNS for " + test.host + detail)
            }
            for cert in checks.tls where cert.incomplete {
                items.append("Certificate for " + cert.host)
            }
            items += MachineState.categories.filter { checks.machine.fingerprints[$0] == nil }
        }
        return items
    }
    var title: String {
        if checks?.rejected == true { return "Don’t sign in on this network" }
        if anomaly { return "Possible DNS redirection" }
        if checks?.differs == true { return "DNS answers disagree" }
        if incomplete { return missingChecks.count == 1 ? "One check didn’t finish" : "Some checks didn’t finish" }
        return checks == nil ? "Both DNS checks passed" : "No anomalies detected"
    }
    var explanation: String? {
        if let rejected = checks?.tls.first(where: { $0.accepted == false }) {
            return "macOS rejected the certificate for " + rejected.host + ". Don’t bypass the warning. Switch to a trusted connection and check again."
        }
        if anomaly {
            let reason: String
            if invalid == "Unexpected answer" { reason = "A nonexistent domain returned an address." }
            else if fixed == "Unexpected answer" { reason = "ipv4only.arpa returned an unexpected address." }
            else { reason = (checks?.dns.first { $0.result == .unexpected }?.host ?? "A test site") + " returned a nonpublic address." }
            return reason + " A Wi-Fi sign-in page can cause this. Use a trusted connection for sensitive tasks."
        }
        if let mismatch = checks?.dns.first(where: { $0.result == .different }) {
            return "Your Mac got a different address for " + mismatch.host + ". Retry on your phone’s hotspot before signing in. VPNs and filters can also change DNS."
        }
        if incomplete {
            let items = missingChecks
            let detail: String
            if items.count == 1, let first = items.first {
                detail = "Unavailable · " + first
            } else {
                var groups = [String]()
                if items.contains(where: { $0.hasPrefix("DNS for") }) { groups.append("DNS") }
                if items.contains(where: { $0.hasPrefix("Certificate for") }) { groups.append("HTTPS certificates") }
                if items.contains(where: MachineState.categories.contains) { groups.append("Mac settings") }
                detail = "Unavailable · " + groups.joined(separator: ", ")
            }
            if !items.isEmpty && items.allSatisfy(MachineState.categories.contains) {
                return detail + "\nRetry, then review these settings in System Settings or Keychain Access if they’re still unavailable."
            }
            return detail + "\nThis may be temporary. Retry now or use your phone’s hotspot before signing in."
        }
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
                (checks.differs || before.differs || checks.unexpected || before.unexpected ||
                 nowDNS.filter { $0.value == .unknown } != oldDNS.filter { $0.value == .unknown }) {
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
        guard let reference, let prior = reference.audit, prior.checks != nil, let audit, let current else { return [] }
        var changes = audit.changes(from: prior)
        if current != reference.reading { changes.insert("Wi-Fi or DNS settings", at: 0) }
        return changes
    }
    var recovered: Bool {
        guard history.count > 1, let now = audit, now.checks != nil, now.explanation == nil,
              let prior = history[1].audit, prior.incomplete, !prior.anomaly, prior.checks?.differs != true,
              let changes = history.first?.changes, !changes.isEmpty,
              changes.allSatisfy({ ["DNS comparison", "DNS probes", "HTTPS validation"].contains($0) }),
              history[0].reading == history[1].reading, differences.isEmpty else { return false }
        return true
    }
    var needsReview: Bool {
        guard let r = current else { return false }
        return reviewed != history.first?.time &&
            ((history.count > 1 && !recovered) || r.external || r.system.isEmpty || Set(r.system) != Set(r.offered)
             || audit?.checks?.machine.proxyEnabled == true || !differences.isEmpty)
    }
    var warning: Bool {
        needsReview || audit?.anomaly == true || audit?.checks?.differs == true || audit?.incomplete == true
    }
    var showsWarningIcon: Bool {
        warning || !differences.isEmpty
    }
    var canAcknowledge: Bool {
        needsReview && audit != nil && audit?.explanation == nil
    }
    private var reviewItems: [String] {
        if !differences.isEmpty { return differences }
        if needsReview { return history.first?.changes ?? [] }
        return []
    }
    private var checkOnlyChanges: Bool {
        !reviewItems.isEmpty && reviewItems.allSatisfy { ["DNS comparison", "DNS probes", "HTTPS validation"].contains($0) }
    }
    var headline: String {
        guard let audit else { return "Checking connection…" }
        if audit.explanation != nil { return audit.title }
        if recovered && !needsReview { return "Checks passed" }
        if !needsReview && !differences.isEmpty { return "Different from reference" }
        if needsReview {
            if reviewItems.contains(where: MachineState.categories.contains) { return "Mac security settings changed" }
            if reviewItems.contains(where: { $0.hasSuffix(" trust anchor") }) {
                return "Certificate authority changed"
            }
            if checkOnlyChanges {
                if reviewItems == ["HTTPS validation"] { return "Certificate checks now pass" }
                if !reviewItems.contains("HTTPS validation") { return "DNS checks now pass" }
                return "Checks now pass"
            }
            if current?.system.isEmpty == true { return "No DNS servers found" }
            if audit.checks?.machine.proxyEnabled == true { return "A proxy is enabled" }
            if reviewItems.contains("Upstream provider or country") { return "DNS provider or location changed" }
            if reviewItems.contains("Network identity") { return "Check the Wi-Fi gateway" }
            if reviewItems.contains("Wi-Fi or DNS settings") { return "Wi-Fi or DNS settings changed" }
            if current?.external == true { return "Check your DNS provider" }
            return "Check your DNS settings"
        }
        return audit.title
    }
    var message: String {
        if let reason = audit?.explanation { return reason }
        if recovered && !needsReview { return "The unavailable checks completed successfully. No action needed for this result." }
        if needsReview || !differences.isEmpty {
            if reviewItems.contains(where: MachineState.categories.contains) {
                return reviewItems.joined(separator: ", ") + ". If you didn’t expect this, pause sign-ins and review these settings in System Settings or Keychain Access."
            }
            let anchors = reviewItems.filter { $0.hasSuffix(" trust anchor") }.map { String($0.dropLast(" trust anchor".count)) }
            if !anchors.isEmpty {
                return "A different authority now vouches for " + anchors.joined(separator: " and ") + ". Certificates can rotate. Check again on a trusted network before signing in."
            }
            if checkOnlyChanges {
                return needsReview
                    ? "The latest checks passed. Compare the earlier result in History before dismissing this notice."
                    : "The latest checks passed. Compare the results in Checks with your saved reference."
            }
            if current?.system.isEmpty == true { return "Your Mac lists no DNS servers. Reconnect to Wi-Fi and check again." }
            if audit?.checks?.machine.proxyEnabled == true {
                return "Confirm the proxy belongs to your VPN or organization before signing in."
            }
            if reviewItems.contains("Upstream provider or country") {
                return "DNS providers can change when you switch Wi-Fi or VPNs. If this was unexpected, check again on a trusted network before signing in."
            }
            if reviewItems.contains("Network identity") {
                return "Lookout saw a different gateway or couldn’t identify it. Confirm the Wi-Fi name with the network owner or use your hotspot."
            }
            return "Your DNS settings may reflect a VPN or a new Wi-Fi network. If you weren’t expecting a change, use a trusted connection before signing in."
        }
        return current?.title ?? ""
    }
}

extension Event {
    // Derive transitions from adjacent observations, including records from older builds.
    func transitions(from previous: Event?) -> [String] {
        guard let previous else { return [] }
        var lines = [String]()
        func change(_ label: String, _ old: String?, _ new: String?) {
            let a = old.flatMap { $0.isEmpty ? nil : $0 }
            let b = new.flatMap { $0.isEmpty ? nil : $0 }
            guard a != b else { return }
            lines.append(label + " · " + (a ?? "Unavailable") + " → " + (b ?? "Unavailable"))
        }
        let before = previous.audit, after = audit
        if let old = before?.checks, let now = after?.checks {
            func compact(_ label: String, _ pairs: [(String,String,String)]) {
                guard let first = pairs.first else { return }
                if pairs.count > 1 && pairs.allSatisfy({ $0.1 == first.1 && $0.2 == first.2 }) {
                    change(label, first.1, first.2)
                } else {
                    for (host, a, b) in pairs { change(label + " · " + host, a, b) }
                }
            }
            func dns(_ result: Finding) -> String {
                switch result {
                case .match, .variable: return "Passed"
                case .unknown: return "Unavailable"
                default: return result.rawValue
                }
            }
            func tls(_ result: Bool?) -> String {
                result.map { $0 ? "Accepted" : "Rejected" } ?? "Unavailable"
            }
            compact("DNS", now.dns.compactMap { test in
                guard let prior = old.dns.first(where: { $0.host == test.host }),
                      dns(test.result) != dns(prior.result) else { return nil }
                return (test.host, dns(prior.result), dns(test.result))
            })
            compact("HTTPS", now.tls.compactMap { test in
                guard let prior = old.tls.first(where: { $0.host == test.host }),
                      test.accepted != prior.accepted else { return nil }
                return (test.host, tls(prior.accepted), tls(test.accepted))
            })
            for host in now.changedRoots(from: old) {
                let a = old.tls.first { $0.host == host }?.name.flatMap { $0.isEmpty ? nil : $0 }
                let b = now.tls.first { $0.host == host }?.name.flatMap { $0.isEmpty ? nil : $0 }
                if a == b { lines.append(host + " · Trust anchor changed") }
                else { change(host, a, b) }
            }
            change("Proxy", old.machine.proxyEnabled ? "On" : "Off", now.machine.proxyEnabled ? "On" : "Off")
            for key in MachineState.categories where old.machine.fingerprints[key] != now.machine.fingerprints[key] {
                if key == "Proxies" && old.machine.proxyEnabled != now.machine.proxyEnabled { continue }
                if old.machine.fingerprints[key] == nil { lines.append(key + " · Available again") }
                else { lines.append(key + (now.machine.fingerprints[key] == nil ? " · Unavailable" : " · Changed")) }
            }
            if old.machine.connection != now.machine.connection {
                change("Gateway ID", old.machine.connection.map { String($0.prefix(8)) },
                       now.machine.connection.map { String($0.prefix(8)) })
            }
        }
        if let before, let after {
            change("Nonexistent domain", before.invalid, after.invalid)
            change("ipv4only.arpa", before.fixed, after.fixed)
            if let a = before.upstream, let b = after.upstream {
                if let old = before.labels[a], let new = after.labels[b], old != new {
                    change("Provider",old,new)
                } else if changes?.contains("Upstream resolver") == true || lines.isEmpty {
                    change("Upstream",a,b)
                }
            }
        }
        change("Network", previous.reading.name, reading.name)
        change("Interface", previous.reading.device, reading.device)
        change("Router", previous.reading.router, reading.router)
        change("DHCP", previous.reading.offered.joined(separator: ", "), reading.offered.joined(separator: ", "))
        change("macOS DNS", previous.reading.system.joined(separator: ", "), reading.system.joined(separator: ", "))
        return lines.isEmpty ? changes ?? [] : lines
    }
}
