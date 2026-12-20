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
    var cache = [String:(Date,String)]()
    func lookup(_ ip: String) async -> String? {
        guard publicIP(ip) else { return nil }
        if let (date,label) = cache[ip], date.timeIntervalSinceNow > -86400 { return label }
        struct Info: Decodable {
            struct Network: Decodable { let org: String?; let isp: String? }
            let country: String
            let connection: Network?
            let success: Bool
            let ip: String
        }
        guard let url = URL(string:"https://ipwho.is/" + ip),
              let (data,_) = try? await URLSession.shared.data(for: URLRequest(url:url,timeoutInterval:5)),
              let info = try? JSONDecoder().decode(Info.self,from:data), info.success else { return nil }
        let label = info.country + " · " + (info.connection?.org ?? info.connection?.isp ?? "Unknown network")
        cache[ip] = (Date(),label)
        return label
    }
}

struct Audit: Codable {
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
        if checks?.differs == true { return "A fixed test domain differs from an encrypted DNS response." }
        if incomplete { return "Some results are unavailable. Open Checks for details." }
        return nil
    }
    func changes(from old: Audit) -> [String] {
        var result = [String]()
        if let checks, let before = old.checks {
            result += checks.machine.changes(from: before.machine)
            if let key = checks.machine.connection, let previous = before.machine.connection, key != previous {
                result.append("Network identity")
            }
            result += checks.changedRoots(from: before).map { $0 + " trust anchor" }
            if checks.dns.map(\.result) != before.dns.map(\.result) &&
                (checks.differs || before.differs || checks.unexpected || before.unexpected) {
                result.append("DNS comparison")
            }
            if checks.tls.map(\.accepted) != before.tls.map(\.accepted) { result.append("HTTPS validation") }
        }
        if invalid != old.invalid || fixed != old.fixed { result.append("DNS probes") }
        if let a = upstream, let b = old.upstream, let now = labels[a], let prior = old.labels[b], now != prior {
            result.append("Upstream provider or country")
        }
        return result
    }
    static func assess(_ result: String, negative: Bool) -> String {
        let ips = result.split(separator:"\n").compactMap { line -> String? in
            let fields = line.split(whereSeparator: \.isWhitespace)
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
    static func query(_ domain: String,_ type: String = "A") -> String {
        command("dig","+time=2","+tries=1","+noall","+comments","+answer",domain,type)
    }
    static func run(_ r: Reading) async -> Audit {
        async let checks = Checks.run(r)
        async let negative = query(UUID().uuidString + ".invalid.")
        async let known = query("ipv4only.arpa.")
        let who = query("whoami.ds.akahelp.net.","TXT")
        let ip = who.split(separator:"\n").first { $0.contains("\"ns\"") }
            .flatMap { $0.split(separator:"\"").dropFirst(3).first }.map(String.init).flatMap { publicIP($0) ? $0 : nil }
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
