import Foundation
import Security
import CryptoKit

func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

struct MachineState: Codable, Equatable {
    let fingerprints: [String:String]
    let connection: String?
    let proxyEnabled: Bool
    static let categories = ["User trust", "Admin trust", "Proxies", "User profiles", "Enrollment"]

    static func hasEnabledProxy(_ proxies: String) -> Bool {
        proxies.split(separator: "\n").contains { line in
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return parts.count == 2 && parts[0].hasSuffix("Enable") && parts[1] == "1"
        }
    }

    static func gatewayMAC(from arpOutput: String, device: String) -> String? {
        guard !device.isEmpty else { return nil }
        for line in arpOutput.split(separator: "\n") {
            let parts = line.split(whereSeparator: \.isWhitespace)
            if parts.count > 5, parts[2] == "at", parts[3].contains(":"), parts[4] == "on", parts[5] == Substring(device) {
                return String(parts[3])
            }
        }
        return nil
    }

    static func capture(_ reading: Reading) async -> Self {
        async let proxies = command("scutil", "--proxy")
        async let profiles = command("profiles", "list", "-type", "configuration", "-output", "stdout-xml")
        async let enrollment = command("profiles", "status", "-type", "enrollment")
        var v4 = in_addr()
        let hasIPv4Router = inet_pton(AF_INET, reading.router, &v4) == 1
        async let arpOutput = hasIPv4Router ? command("arp", "-n", reading.router) : ""

        var values = [String:String]()
        for (domain, name) in [(SecTrustSettingsDomain.user, "User trust"), (.admin, "Admin trust")] {
            var data: CFData?
            let status = SecTrustSettingsCreateExternalRepresentation(domain, &data)
            if status == errSecNoTrustSettings { values[name] = "empty" }
            if status == 0, let data { values[name] = digest(data as Data) }
        }
        let (proxyText, profileText, enrollmentText, arpText) = await (proxies, profiles, enrollment, arpOutput)
        for (key, value) in [("Proxies", proxyText), ("User profiles", profileText), ("Enrollment", enrollmentText)] where !value.isEmpty {
            values[key] = digest(Data(value.utf8))
        }
        let enabled = hasEnabledProxy(proxyText)
        let connection = gatewayMAC(from: arpText, device: reading.device).map { mac in
            digest(Data([reading.name, reading.router, mac].joined(separator: "|").utf8))
        }
        return Self(fingerprints: values, connection: connection, proxyEnabled: enabled)
    }

    func changes(from previous: Self) -> [String] {
        Self.categories.filter { previous.fingerprints[$0] != fingerprints[$0] }
    }
}

enum Finding: String, Codable {
    case match = "Matches"
    case different = "Different answers"
    case variable = "May vary by region"
    case unknown = "Unavailable"
    case unexpected = "Unexpected answer"
}

struct Comparison: Codable, Equatable {
    let host: String
    let system: [String]
    let google: [String]
    let cloudflare: [String]

    private static func isAppleAddress(_ ip: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, ip, &v4) == 1 {
            return UInt32(bigEndian: v4.s_addr) >> 24 == 17
        }
        if inet_pton(AF_INET6, ip, &v6) == 1 {
            return withUnsafeBytes(of: v6) { $0.starts(with: [0x26, 0x20, 0x01, 0x49]) }
        }
        return false
    }

    private static func sameRegionalPrefix(_ a: String, _ b: String) -> Bool {
        var a4 = in_addr(), b4 = in_addr()
        if inet_pton(AF_INET, a, &a4) == 1, inet_pton(AF_INET, b, &b4) == 1 {
            return (UInt32(bigEndian: a4.s_addr) >> 16) == (UInt32(bigEndian: b4.s_addr) >> 16)
        }
        var a6 = in6_addr(), b6 = in6_addr()
        if inet_pton(AF_INET6, a, &a6) == 1, inet_pton(AF_INET6, b, &b6) == 1 {
            return withUnsafeBytes(of: a6) { pa in
                withUnsafeBytes(of: b6) { pb in pa.prefix(4).elementsEqual(pb.prefix(4)) }
            }
        }
        return false
    }

    var result: Finding {
        guard !system.isEmpty else { return .unknown }
        if system.contains(where: { !publicIP($0) }) { return .unexpected }
        let localSet = Set(system.compactMap(canonicalIP))
        let googleSet = Set(google.compactMap(canonicalIP))
        let cloudflareSet = Set(cloudflare.compactMap(canonicalIP))
        guard !googleSet.isEmpty, !cloudflareSet.isEmpty else { return .unknown }
        let both = googleSet.intersection(cloudflareSet)
        if localSet.isSubset(of: both) { return .match }
        if host == "account.apple.com" {
            let either = googleSet.union(cloudflareSet)
            if localSet.isSubset(of: either) { return .match }
            if localSet.allSatisfy({ ip in
                Self.isAppleAddress(ip) || either.contains(where: { Self.sameRegionalPrefix(ip, $0) })
            }) {
                return .variable
            }
            return .different
        }
        return .different
    }

    static func parseSystem(_ response: String) -> [String] {
        var result = Set<String>()
        for line in response.split(separator: "\n") {
            guard line.hasPrefix("ip_address: ") || line.hasPrefix("ipv6_address: "),
                  let raw = line.split(whereSeparator: \.isWhitespace).last.map(String.init),
                  let canonical = canonicalIP(raw) else { continue }
            result.insert(canonical)
        }
        return result.sorted()
    }

    static func check(_ host: String, session: URLSession? = nil) async -> Self {
        let ownsSession = session == nil
        let activeSession = session ?? URLSession(configuration: .brief, delegate: ProbeDelegate(), delegateQueue: nil)
        defer { if ownsSession { activeSession.invalidateAndCancel() } }
        async let google = remote("https://dns.google/resolve", host, session: activeSession)
        async let cloudflare = remote("https://cloudflare-dns.com/dns-query", host, session: activeSession)
        async let response = command("dscacheutil", "-q", "host", "-a", "name", host)
        return await Self(host: host, system: parseSystem(response), google: google, cloudflare: cloudflare)
    }

    private static func remoteRecord(_ endpoint: String, _ host: String, type: String, expectedType: Int, session: URLSession) async -> [String]? {
        struct Reply: Decodable {
            struct Record: Decodable { let type: Int; let data: String }
            let Status: Int
            let Answer: [Record]?
        }
        guard var components = URLComponents(string: endpoint) else { return nil }
        components.queryItems = [URLQueryItem(name: "name", value: host), URLQueryItem(name: "type", value: type)]
        guard let url = components.url else { return nil }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 6)
        request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        guard let (data, response) = try? await session.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let reply = try? JSONDecoder().decode(Reply.self, from: data), reply.Status == 0 else { return nil }
        let answers = (reply.Answer ?? []).filter { $0.type == expectedType }.compactMap { canonicalIP($0.data) }
        return Array(Set(answers)).sorted()
    }

    static func remote(_ endpoint: String, _ host: String, session: URLSession) async -> [String] {
        async let v4 = remoteRecord(endpoint, host, type: "A", expectedType: 1, session: session)
        async let v6 = remoteRecord(endpoint, host, type: "AAAA", expectedType: 28, session: session)
        guard let a = await v4, let aaaa = await v6 else { return [] }
        return Array(Set(a + aaaa)).sorted()
    }
}

extension URLSessionConfiguration {
    /// Request timeouts only cover silence, so also limit how long a slow server can keep a request open.
    static var brief: URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = 60
        return configuration
    }
}

// Use the system trust decision, never accept invalid certificates or follow redirects.
final class ProbeDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var observed: Certificate?
    var result: Certificate? { lock.withLock { observed } }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = space.serverTrust else { completionHandler(.cancelAuthenticationChallenge,nil); return }
        let valid = SecTrustEvaluateWithError(trust,nil)
        let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
        let root = chain?.last
        let observation = Certificate(host: space.host, accepted: valid,
            anchor: root.map { digest(SecCertificateCopyData($0) as Data) },
            name: root.flatMap { (SecCertificateCopySubjectSummary($0) as String?).map(singleLine) })
        lock.withLock { observed = observation }
        completionHandler(valid ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
}

struct Certificate: Codable, Equatable {
    let host: String
    let accepted: Bool?
    let anchor: String?
    let name: String?
    var incomplete: Bool { accepted == nil || (accepted == true && anchor == nil) }

    static func check(_ host: String) async -> Self {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.path = "/"
        guard let url = components.url else {
            return Certificate(host: host, accepted: nil, anchor: nil, name: nil)
        }
        let delegate = ProbeDelegate()
        let session = URLSession(configuration: .brief, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 7)
        request.httpMethod = "HEAD"
        let response = try? await session.data(for: request)
        if let result = delegate.result, result.host == host, result.accepted == false || response != nil { return result }
        return Certificate(host: host, accepted: nil, anchor: nil, name: nil)
    }
}

struct Checks: Codable, Equatable {
    let dns: [Comparison]
    let tls: [Certificate]
    let machine: MachineState
    var rejected: Bool { tls.contains { $0.accepted == false } }
    var unexpected: Bool { dns.contains { $0.result == .unexpected } }
    var differs: Bool { dns.contains { $0.result == .different } }
    var incomplete: Bool {
        dns.contains { $0.result == .unknown } || tls.contains(where: \.incomplete)
            || machine.fingerprints.count != MachineState.categories.count
    }

    static func run(_ reading: Reading) async -> Self {
        let dohSession = URLSession(configuration: .brief, delegate: ProbeDelegate(), delegateQueue: nil)
        defer { dohSession.invalidateAndCancel() }
        async let first = Comparison.check("one.one.one.one", session: dohSession)
        async let second = Comparison.check("dns.google", session: dohSession)
        async let apple = Comparison.check("account.apple.com", session: dohSession)
        async let account = Certificate.check("account.apple.com")
        async let github = Certificate.check("github.com")
        async let machine = MachineState.capture(reading)
        return await Checks(dns: [first, second, apple], tls: [account, github], machine: machine)
    }

    func changedRoots(from old: Checks) -> [String] {
        tls.compactMap { cert in
            guard let prior = old.tls.first(where: { $0.host == cert.host })?.anchor,
                  let anchor = cert.anchor, prior != anchor else { return nil }
            return cert.host
        }
    }
}
