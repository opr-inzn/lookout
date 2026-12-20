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

    static func capture(_ reading: Reading) -> Self {
        var values = [String:String]()
        for (domain, name) in [(SecTrustSettingsDomain.user, "User trust"), (.admin, "Admin trust")] {
            var data: CFData?
            let status = SecTrustSettingsCreateExternalRepresentation(domain, &data)
            if status == errSecNoTrustSettings { values[name] = "empty" }
            if status == 0, let data { values[name] = digest(data as Data) }
        }
        let proxies = command("scutil", "--proxy")
        let profiles = command("profiles", "list", "-type", "configuration", "-output", "stdout-xml")
        let enrollment = command("profiles", "status", "-type", "enrollment")
        for (key, value) in [("Proxies", proxies), ("User profiles", profiles), ("Enrollment", enrollment)] where !value.isEmpty {
            values[key] = digest(Data(value.utf8))
        }
        let enabled = proxies.split(separator: "\n").contains {
            $0.contains("Enable : 1") || $0.contains("AutoDiscoveryEnable : 1")
        }
        var connection: String?
        var v4 = in_addr()
        if inet_pton(AF_INET,reading.router,&v4) == 1 {
            let parts = command("arp","-n",reading.router).split(separator: " ")
            if parts.count > 5, parts[3].contains(":"), parts[5] == Substring(reading.device) {
                connection = digest(Data([reading.name,reading.router,String(parts[3])].joined(separator: "|").utf8))
            }
        }
        return Self(fingerprints: values, connection: connection, proxyEnabled: enabled)
    }

    func changes(from previous: Self) -> [String] {
        Self.categories.filter { key in
            guard let a = previous.fingerprints[key], let b = fingerprints[key] else { return false }
            return a != b
        }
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

    var result: Finding {
        guard !system.isEmpty else { return .unknown }
        if system.contains(where: { !publicIP($0) }) { return .unexpected }
        guard !google.isEmpty, !cloudflare.isEmpty else { return .unknown }
        let both = Set(google).intersection(cloudflare)
        if Set(system).isSubset(of: both) { return .match }
        if host == "account.apple.com" { return .variable }
        return .different
    }

    static func check(_ host: String) async -> Self {
        async let google = remote("https://dns.google/resolve", host)
        async let cloudflare = remote("https://cloudflare-dns.com/dns-query", host)
        let response = command("dscacheutil", "-q", "host", "-a", "name", host)
        let local = response.split(separator: "\n").compactMap { line -> String? in
            guard line.hasPrefix("ip_address: ") else { return nil }
            return line.split(separator: " ").last.map(String.init)
        }
        return await Self(host: host, system: local.sorted(), google: google, cloudflare: cloudflare)
    }

    static func remote(_ endpoint: String, _ host: String) async -> [String] {
        struct Reply: Decodable {
            struct Record: Decodable { let type: Int; let data: String }
            let Status: Int
            let Answer: [Record]
        }
        guard let url = URL(string: endpoint + "?name=" + host + "&type=A") else { return [] }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 6)
        request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        let session = URLSession(configuration: .ephemeral, delegate: ProbeDelegate(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        guard let (data, response) = try? await session.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let reply = try? JSONDecoder().decode(Reply.self, from: data), reply.Status == 0 else { return [] }
        return reply.Answer.filter { $0.type == 1 }.map(\.data).sorted()
    }
}

// Use the system trust decision, never accept invalid certificates or follow redirects.
private final class ProbeDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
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
            name: root.flatMap { SecCertificateCopySubjectSummary($0) as String? })
        lock.withLock { observed = observation }
        completionHandler(valid ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
}

struct Certificate: Codable, Equatable {
    let host: String
    let accepted: Bool?
    let anchor: String?
    let name: String?

    static func check(_ host: String) async -> Self {
        let delegate = ProbeDelegate()
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: URL(string: "https://" + host + "/")!,timeoutInterval: 7)
        request.httpMethod = "HEAD"
        let response = try? await session.data(for: request)
        if let result = delegate.result, result.host == host, result.accepted == false || response != nil { return result }
        return Certificate(host: host, accepted: nil, anchor: nil, name: nil)
    }
}

struct Checks: Codable {
    let dns: [Comparison]
    let tls: [Certificate]
    let machine: MachineState
    var rejected: Bool { tls.contains { $0.accepted == false } }
    var unexpected: Bool { dns.contains { $0.result == .unexpected } }
    var differs: Bool { dns.contains { $0.result == .different } }
    var incomplete: Bool {
        dns.contains { $0.result == .unknown } || tls.contains { $0.accepted == nil || $0.anchor == nil }
            || machine.fingerprints.count != MachineState.categories.count
    }

    static func run(_ reading: Reading) async -> Self {
        async let first = Comparison.check("one.one.one.one")
        async let second = Comparison.check("dns.google")
        async let apple = Comparison.check("account.apple.com")
        async let account = Certificate.check("account.apple.com")
        async let github = Certificate.check("github.com")
        let machine = MachineState.capture(reading)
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
