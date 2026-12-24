import Foundation

/// Sends a short message to an ntfy topic. It never includes photos, device names or network details.
enum Ntfy {
    enum Outcome: Equatable { case sent, retry, rejected }

    static func newTopic() -> String {
        let letters = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        return "https://ntfy.sh/lookout-" + String((0..<24).map { _ in letters.randomElement()! })
    }

    /// Accepts an HTTPS server followed by a single topic name.
    static func endpoint(_ text: String) -> URL? {
        guard let parts = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme?.lowercased() == "https", parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.range(of: "^/[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else { return nil }
        return parts.url
    }

    /// A login page can also answer 200, so only ntfy's own confirmation counts as sent.
    static func outcome(status: Int, body: Data) -> Outcome {
        struct Reply: Decodable { let event: String }
        if status == 200 { return (try? JSONDecoder().decode(Reply.self, from: body))?.event == "message" ? .sent : .rejected }
        return status == 408 || status == 429 || status >= 500 ? .retry : .rejected
    }

    /// Redirects could carry the message to another host.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }

    private static let session = URLSession(configuration: .ephemeral, delegate: NoRedirects(), delegateQueue: nil)

    /// Retries connection problems until the window closes. Returns false when rejected, expired or cancelled.
    static func send(_ title: String, _ message: String, to url: URL, retryFor window: TimeInterval) async -> Bool {
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.httpBody = Data(message.utf8)
        request.setValue(title, forHTTPHeaderField: "Title")
        request.setValue("high", forHTTPHeaderField: "Priority")
        request.setValue("unlock", forHTTPHeaderField: "Tags")
        request.setValue("Lookout", forHTTPHeaderField: "User-Agent")
        let deadline = Date() + window
        var delay = 2.0
        while !Task.isCancelled {
            if let (data, response) = try? await session.data(for: request), let http = response as? HTTPURLResponse {
                switch outcome(status: http.statusCode, body: data) {
                case .sent: return true
                case .rejected: return false
                case .retry: break
                }
            }
            guard Date() + delay < deadline else { return false }
            try? await Task.sleep(for: .seconds(delay))
            delay = min(delay * 2, 60)
        }
        return false
    }
}
