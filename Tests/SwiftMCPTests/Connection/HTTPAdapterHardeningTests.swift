#if Server
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import HTTPTypes
import NIOHTTP1
import Testing
@testable import SwiftMCP

@Suite("HTTP adapter hardening (A1 redaction, A2 RFC 9112 §3.2 Host, A3 bearer case)")
struct HTTPAdapterHardeningTests {

    // MARK: - A1: HTTPLogger redaction

    @Test("HTTPLogger redacts Authorization, Proxy-Authorization, Cookie, and Set-Cookie case-insensitively")
    func httpLoggerRedactsSensitiveHeaders() {
        let reqHeaders = HTTPHeaders([
            ("Host", "127.0.0.1:56300"),
            ("Authorization", "Bearer super-secret-token"),
            ("proxy-authorization", "Basic c2VjcmV0"),
            ("COOKIE", "sid=secret-cookie-value"),
            ("Content-Type", "application/json")
        ])
        let reqHead = HTTPRequestHead(version: .http1_1, method: .POST, uri: "/mcp", headers: reqHeaders)
        let reqLog = HTTPLogger.formatRequest(head: reqHead, body: "{\"ok\":true}")

        #expect(reqLog.contains("Authorization: <redacted>"))
        #expect(reqLog.contains("proxy-authorization: <redacted>"))
        #expect(reqLog.contains("COOKIE: <redacted>"))
        #expect(reqLog.contains("Host: 127.0.0.1:56300"))
        #expect(reqLog.contains("Content-Type: application/json"))
        #expect(!reqLog.contains("super-secret-token"))
        #expect(!reqLog.contains("c2VjcmV0"))
        #expect(!reqLog.contains("secret-cookie-value"))

        let resHeaders = HTTPHeaders([
            ("Content-Type", "text/event-stream"),
            ("Set-Cookie", "session=response-secret; HttpOnly"),
            ("authorization", "Bearer echoed-secret")
        ])
        let resHead = HTTPResponseHead(version: .http1_1, status: .ok, headers: resHeaders)
        let resLog = HTTPLogger.formatResponse(head: resHead, body: "")
        let sseLog = HTTPLogger.formatResponseHead(resHead)

        for log in [resLog, sseLog] {
            #expect(log.contains("Set-Cookie: <redacted>"))
            #expect(log.contains("authorization: <redacted>"))
            #expect(log.contains("Content-Type: text/event-stream"))
            #expect(!log.contains("response-secret"))
            #expect(!log.contains("echoed-secret"))
        }
    }

    // MARK: - A2: RFC 9112 §3.2 Host & absolute-form validation

    @Test("HTTP1RequestTargetAndHostValidator validates raw HTTPRequestHead rules")
    func validatorHeadRules() {
        let duplicateHost = HTTPRequestHead(
            version: .http1_1,
            method: .POST,
            uri: "/mcp",
            headers: HTTPHeaders([("Host", "127.0.0.1:56300"), ("Host", "127.0.0.1:56300")])
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: duplicateHost) != nil)

        let emptyHost = HTTPRequestHead(
            version: .http1_1,
            method: .GET,
            uri: "/mcp",
            headers: HTTPHeaders([("Host", "")])
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: emptyHost) != nil)

        let mismatchedAbsolute = HTTPRequestHead(
            version: .http1_1,
            method: .GET,
            uri: "http://evil.example/mcp",
            headers: HTTPHeaders([("Host", "127.0.0.1:56300")])
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: mismatchedAbsolute) != nil)

        let matchingAbsolute = HTTPRequestHead(
            version: .http1_1,
            method: .GET,
            uri: "http://LOCALHOST:56300/mcp",
            headers: HTTPHeaders([("Host", "localhost:56300")])
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: matchingAbsolute) == nil)

        let originFormWithURLQuery = HTTPRequestHead(
            version: .http1_1,
            method: .GET,
            uri: "/mcp?next=http://evil.example",
            headers: HTTPHeaders([("Host", "127.0.0.1:56300")])
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: originFormWithURLQuery) == nil)
    }

    #if !os(Windows)
    @Test("Real NIO pipeline rejects duplicate Host, empty Host, and mismatched absolute-form target with 400 and closes")
    func realNIORejectsMalformedHostAndAbsoluteForm() async throws {
        let transport = HTTPSSETransport(server: Calculator(), host: "127.0.0.1", port: 0)
        transport.addRoute(.get, "/ok", handler: { _ in
            HTTPRouteResponse(status: .ok, body: Data("ok".utf8))
        })
        try await transport.start()
        defer { Task { try? await transport.stop() } }
        let port = transport.port

        let badRawRequests: [(name: String, raw: String)] = [
            (
                "duplicate Host",
                "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
            ),
            (
                "empty Host",
                "GET /ok HTTP/1.1\r\nHost: \r\n\r\n"
            ),
            (
                "empty first Host then valid Host",
                "GET /ok HTTP/1.1\r\nHost: \r\nHost: 127.0.0.1:\(port)\r\n\r\n"
            ),
            (
                "mismatched absolute-form target",
                "GET http://evil.example/ok HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
            )
        ]

        for (name, raw) in badRawRequests {
            let reply = try await sendRawLoopback(port: port, name: name, rawRequest: raw, expectClose: true)
            #expect(reply.hasPrefix("HTTP/1.1 400 "), "Expected 400 for \(name), got: \(reply.prefix(80))")
            #expect(reply.lowercased().contains("connection: close"), "Expected Connection: close for \(name)")
        }

        // Valid origin-form and matching absolute-form both reach the route.
        let validOrigin = try await sendRawLoopback(
            port: port,
            name: "validOrigin",
            rawRequest: "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n",
            expectClose: false
        )
        #expect(validOrigin.hasPrefix("HTTP/1.1 200 "))

        let validAbsolute = try await sendRawLoopback(
            port: port,
            name: "validAbsolute",
            rawRequest: "GET http://LOCALHOST:\(port)/ok HTTP/1.1\r\nHost: localhost:\(port)\r\nConnection: close\r\n\r\n",
            expectClose: false
        )
        #expect(validAbsolute.hasPrefix("HTTP/1.1 200 "))
    }

    private func sendRawLoopback(
        port: Int,
        name: String,
        rawRequest: String,
        expectClose: Bool
    ) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let sock = socket(AF_INET, SOCK_STREAM, 0)
                guard sock >= 0 else {
                    continuation.resume(throwing: TestError("[\(name)] socket() failed"))
                    return
                }
                defer { close(sock) }

                var timeout = timeval(tv_sec: 5, tv_usec: 0)
                _ = setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                _ = setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = in_port_t(UInt16(port).bigEndian)
                addr.sin_addr.s_addr = inet_addr("127.0.0.1")

                let connected = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard connected == 0 else {
                    continuation.resume(throwing: TestError("[\(name)] connect() failed: \(errno)"))
                    return
                }

                let bytes = Array(rawRequest.utf8)
                var sent = 0
                while sent < bytes.count {
                    let count = bytes.withUnsafeBytes { rawBuf -> Int in
                        guard let base = rawBuf.baseAddress else { return -1 }
                        return send(sock, base.advanced(by: sent), rawBuf.count - sent, 0)
                    }
                    if count < 0 {
                        if errno == EINTR { continue }
                        continuation.resume(throwing: TestError("[\(name)] send() failed: \(errno)"))
                        return
                    }
                    sent += count
                }

                let delimiter = Data("\r\n\r\n".utf8)
                var received = Data()
                var chunk = [UInt8](repeating: 0, count: 4096)
                while true {
                    let count = chunk.withUnsafeMutableBytes { rawBuf -> Int in
                        guard let base = rawBuf.baseAddress else { return -1 }
                        return recv(sock, base, rawBuf.count, 0)
                    }
                    if count < 0 {
                        if errno == EINTR { continue }
                        continuation.resume(throwing: TestError("[\(name)] recv() failed: \(errno) (got \(received.count) bytes)"))
                        return
                    }
                    if count == 0 { break }
                    received.append(contentsOf: chunk[..<count])
                    if !expectClose, Self.hasCompleteHTTPResponse(received, delimiter: delimiter) {
                        break
                    }
                }

                continuation.resume(returning: String(bytes: received, encoding: .utf8) ?? "")
            }
        }
    }

    private static func hasCompleteHTTPResponse(_ data: Data, delimiter: Data) -> Bool {
        guard let range = data.range(of: delimiter),
              let head = String(bytes: data[..<range.lowerBound], encoding: .utf8) else {
            return false
        }
        let bodyCount = data.count - range.upperBound
        for line in head.components(separatedBy: "\r\n") {
            let lower = line.lowercased()
            if lower.hasPrefix("content-length:") {
                let rawLength = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                if let expected = Int(rawLength) {
                    return bodyCount >= expected
                }
            }
        }
        return false
    }
    #endif

    // MARK: - A3: Case-insensitive Bearer scheme (RFC 9110 §11.1)

    @Test("HTTPRouteRequest.bearerToken accepts case-insensitive Bearer scheme with single space")
    func bearerTokenCaseInsensitiveScheme() {
        func request(auth: String?) -> HTTPRouteRequest<Data?> {
            var fields = HTTPFields()
            if let auth {
                fields[.authorization] = auth
            }
            return HTTPRouteRequest(
                method: .post,
                uri: "/mcp",
                path: "/mcp",
                headerFields: fields,
                body: nil,
                pathParams: [:],
                queryParams: []
            )
        }

        #expect(request(auth: "Bearer tok_123").bearerToken == "tok_123")
        #expect(request(auth: "bearer tok_123").bearerToken == "tok_123")
        #expect(request(auth: "BEARER tok_123").bearerToken == "tok_123")
        #expect(request(auth: "BeArEr tok_123").bearerToken == "tok_123")

        #expect(request(auth: nil).bearerToken == nil)
        #expect(request(auth: "Basic tok_123").bearerToken == nil)
        #expect(request(auth: "Bearer ").bearerToken == nil)
        #expect(request(auth: "Bearer  tok_123").bearerToken == nil)
        #expect(request(auth: "bearer tok_123 extra").bearerToken == nil)
    }
}
#endif
