import Foundation

/// Sends a short message to an ntfy topic. It never includes device names or network details.
enum Ntfy {
    enum Outcome: Equatable { case sent, busy, intercepted, rejected }

    static func newTopic() -> String {
        let letters = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        return "https://ntfy.sh/lookout-" + String((0..<24).map { _ in letters.randomElement()! })
    }

    /// The ntfy app subscribes by topic name and rejects a full address. It asks for other servers separately.
    static func topicName(_ address: String) -> String { endpoint(address)?.lastPathComponent ?? address }

    /// Hides the default server. Other servers keep the full address, so it's clear where alerts go.
    static func displayName(_ address: String) -> String {
        let server = "https://ntfy.sh/"
        return address.hasPrefix(server) ? String(address.dropFirst(server.count)) : address
    }

    /// Accepts a topic name on ntfy.sh, or an HTTPS server followed by a single topic name.
    static func endpoint(_ text: String) -> URL? {
        var address = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if address.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil { address = "https://ntfy.sh/" + address }
        guard let parts = URLComponents(string: address),
              parts.scheme?.lowercased() == "https", parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.range(of: "^/[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else { return nil }
        return parts.url
    }

    /// A login page can also answer 200, so only ntfy's own confirmation counts as sent.
    static func outcome(status: Int, body: Data) -> Outcome {
        struct Reply: Decodable { let event: String }
        if status == 200 { return (try? JSONDecoder().decode(Reply.self, from: body))?.event == "message" ? .sent : .intercepted }
        if (300..<400).contains(status) || status == 407 || status == 511 { return .intercepted }
        return status == 408 || status == 429 || status >= 500 ? .busy : .rejected
    }

    /// Redirects could carry the message to another host.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }

    private static let session = URLSession(configuration: .brief, delegate: NoRedirects(), delegateQueue: nil)

    /// Headers only carry ASCII, and formatted times can contain special spaces.
    private static func header(_ text: String) -> String {
        text.allSatisfy(\.isASCII) ? text : "=?UTF-8?B?" + Data(text.utf8).base64EncodedString() + "?="
    }

    static func unlockMessage(_ time: Date, source: String?) -> String {
        (source.map { $0 + ". " } ?? "") + "Unlocked at " + time.formatted(date: .abbreviated, time: .standard)
    }

    static func request(_ title: String, _ message: String, photo: Data?, to url: URL) -> URLRequest {
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.httpBody = photo ?? Data(message.utf8)
        if photo != nil {
            request.setValue("unlock.jpg", forHTTPHeaderField: "Filename")
            request.setValue(header(message), forHTTPHeaderField: "Message")
        }
        request.setValue(header(title), forHTTPHeaderField: "Title")
        request.setValue("high", forHTTPHeaderField: "Priority")
        request.setValue("unlock", forHTTPHeaderField: "Tags")
        request.setValue("Lookout", forHTTPHeaderField: "User-Agent")
        return request
    }

    /// Retries while offline, behind a login page or when the server is busy. Returns false when rejected, expired or cancelled.
    /// Asks for the photo before every attempt, so one that was deleted meanwhile isn't uploaded.
    static func send(_ title: String, _ message: String, photo: @MainActor @Sendable () -> Data? = { nil },
                     to url: URL, retryFor window: Duration) async -> Bool {
        // Stands still while the Mac sleeps.
        let clock = SuspendingClock()
        let deadline = clock.now + window
        var delay = Duration.seconds(2)
        var includesPhoto = true
        var refusals = 0
        while !Task.isCancelled {
            let image = includesPhoto ? await photo() : nil
            if let (data, response) = try? await session.data(for: request(title, message, photo: image, to: url)),
               let status = (response as? HTTPURLResponse)?.statusCode {
                switch outcome(status: status, body: data) {
                case .sent: return true
                case .rejected:
                    guard image != nil else { return false }
                    // Servers limit attachments. The alert matters more than its photo.
                    includesPhoto = false
                    continue
                case .busy where image != nil:
                    refusals += 1
                    // 429 can also mean that the daily allowance for attachments is used up.
                    if status == 429 || refusals == 3 {
                        includesPhoto = false
                        continue
                    }
                case .busy, .intercepted: break
                }
            }
            guard clock.now + delay < deadline else { return false }
            try? await Task.sleep(for: delay, clock: clock)
            delay = min(delay * 2, .seconds(60))
        }
        return false
    }
}
