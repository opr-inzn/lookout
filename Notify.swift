import Foundation

/// Sends a short message to an ntfy topic. It never includes device names or network details.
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

    /// Headers only carry ASCII, and formatted times can contain special spaces.
    private static func header(_ text: String) -> String {
        text.allSatisfy(\.isASCII) ? text : "=?UTF-8?B?" + Data(text.utf8).base64EncodedString() + "?="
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

    /// Retries connection problems until the window closes. Returns false when rejected, expired or cancelled.
    static func send(_ title: String, _ message: String, photo: Data? = nil, to url: URL, retryFor window: TimeInterval) async -> Bool {
        var photo = photo
        let deadline = Date() + window
        var delay = 2.0
        while !Task.isCancelled {
            if let (data, response) = try? await session.data(for: request(title, message, photo: photo, to: url)), let http = response as? HTTPURLResponse {
                let outcome = outcome(status: http.statusCode, body: data)
                // Servers limit attachments. The alert matters more than its photo.
                if outcome != .sent, photo != nil {
                    photo = nil
                    continue
                }
                switch outcome {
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
