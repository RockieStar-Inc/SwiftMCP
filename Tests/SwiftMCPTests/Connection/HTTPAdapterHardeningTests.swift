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

        let missingHostHTTP11 = HTTPRequestHead(
            version: .http1_1,
            method: .GET,
            uri: "/mcp",
            headers: HTTPHeaders()
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: missingHostHTTP11) != nil)

        let missingHostHTTP10 = HTTPRequestHead(
            version: .http1_0,
            method: .GET,
            uri: "/mcp",
            headers: HTTPHeaders()
        )
        #expect(HTTP1RequestTargetAndHostValidator.validationFailureReason(for: missingHostHTTP10) == nil)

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
                "missing Host on HTTP/1.1",
                "GET /ok HTTP/1.1\r\n\r\n"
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

        // HTTP/1.0 without Host remains allowed.
        let http10NoHost = try await sendRawLoopback(
            port: port,
            name: "http10NoHost",
            rawRequest: "GET /ok HTTP/1.0\r\n\r\n",
            expectClose: false
        )
        #expect(http10NoHost.hasPrefix("HTTP/1.0 200 ") || http10NoHost.hasPrefix("HTTP/1.1 200 "))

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

    @Test("Pipelined bad + good requests in one write yield only one 400 response, EOF, and never reach handler")
    func pipelinedBadThenGoodNeverReachesEngine() async throws {
        let transport = HTTPSSETransport(server: Calculator(), host: "127.0.0.1", port: 0)
        let okHits = HTTPTransportBox(0)
        transport.addRoute(.get, "/ok", handler: { _ in
            okHits.modify { $0 += 1 }
            return HTTPRouteResponse(status: .ok, body: Data("reached-ok".utf8))
        })
        try await transport.start()
        defer { Task { try? await transport.stop() } }
        let port = transport.port

        let pipelined =
            "GET /ok HTTP/1.1\r\nHost: \r\n\r\n"
            + "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n"
        let reply = try await sendRawLoopback(
            port: port,
            name: "pipelinedBadThenGood",
            rawRequest: pipelined,
            expectClose: true
        )

        #expect(reply.hasPrefix("HTTP/1.1 400 "))
        #expect(!reply.contains("HTTP/1.1 200"))
        #expect(!reply.contains("reached-ok"))
        #expect(okHits.value == 0)
    }

    // MARK: - C1: sessionBearerBinding opt-out and currentAuthorizationHeader TaskLocal

    @Test("sessionBearerBinding = false skips token binding, 24h expiry, and authorizationHandler")
    func sessionBearerBindingOptOutSkipsExpiryAndAuthHandler() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        transport.sessionBearerBinding = false
        let authHandlerCalls = HTTPTransportBox(0)
        transport.authorizationHandler = { _ in
            authHandlerCalls.modify { $0 += 1 }
            return .unauthorized("should not be invoked")
        }
        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        var initHeaders: HTTPFields = [
            .accept: "application/json, text/event-stream",
            .contentType: "application/json",
            .authorization: "Bearer launch-key"
        ]
        let initBody = try HTTPTransportTestHelpers.encode(HTTPTransportTestHelpers.initializeRequest())
        let initExchange = await adapter.send(method: .post, path: "/mcp", headerFields: initHeaders, body: initBody)
        #expect(initExchange.status == .ok)
        let initText = await drainSSE(initExchange.body)
        #expect(initText.contains("serverInfo"))
        let sessionIDString = try #require(initExchange.headerFields[.mcpSessionID])
        let sessionUUID = try #require(UUID(uuidString: sessionIDString))
        let session = try #require(await transport.sessionManager.existingSession(id: sessionUUID))
        #expect(await session.accessToken == nil)

        // Even if a session has a stored expired token, sessionBearerBinding = false ignores it.
        await session.setAccessToken("stale-token")
        await session.setAccessTokenExpiry(Date.distantPast)

        initHeaders[.mcpSessionID] = sessionIDString
        let pingBody = try HTTPTransportTestHelpers.encode(.request(id: 2, method: "ping"))
        let pingExchange = await adapter.send(method: .post, path: "/mcp", headerFields: initHeaders, body: pingBody)
        #expect(pingExchange.status == .ok)
        let pingText = await drainSSE(pingExchange.body)
        #expect(pingText.contains("\"id\":2"))
        #expect(authHandlerCalls.value == 0)
    }

    @Test("sessionBearerBinding = true (default) preserves upstream 24h expiry enforcement")
    func sessionBearerBindingDefaultEnforcesExpiry() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        var headers: HTTPFields = [
            .accept: "application/json, text/event-stream",
            .contentType: "application/json",
            .authorization: "Bearer launch-key"
        ]
        let initBody = try HTTPTransportTestHelpers.encode(HTTPTransportTestHelpers.initializeRequest())
        let initExchange = await adapter.send(method: .post, path: "/mcp", headerFields: headers, body: initBody)
        #expect(initExchange.status == .ok)
        let initText = await drainSSE(initExchange.body)
        #expect(initText.contains("serverInfo"))
        let sessionIDString = try #require(initExchange.headerFields[.mcpSessionID])
        let sessionUUID = try #require(UUID(uuidString: sessionIDString))
        let session = try #require(await transport.sessionManager.existingSession(id: sessionUUID))
        #expect(await session.accessToken == "launch-key")

        await session.setAccessTokenExpiry(Date.distantPast)
        headers[.mcpSessionID] = sessionIDString
        let pingBody = try HTTPTransportTestHelpers.encode(.request(id: 2, method: "ping"))
        let pingExchange = await adapter.send(method: .post, path: "/mcp", headerFields: headers, body: pingBody)
        #expect(pingExchange.status == .unauthorized)
    }

    private func drainSSE(_ body: InMemoryHTTPServerAdapter.ExchangeBody) async -> String {
        guard case .sse(let stream) = body else { return "" }
        var data = Data()
        for await chunk in stream { data.append(chunk) }
        return String(bytes: data, encoding: .utf8) ?? ""
    }

    @Test("HTTPSSETransport.currentAuthorizationHeader exposes the active request Authorization header")
    func currentAuthorizationHeaderTaskLocal() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        transport.sessionBearerBinding = false
        let captured = HTTPTransportBox<[String?]>([])
        transport.addRoute(.get, "/auth-echo", handler: { _ in
            let header = HTTPSSETransport.currentAuthorizationHeader
            captured.modify { $0.append(header) }
            return HTTPRouteResponse(status: .ok, body: Data("ok".utf8))
        })
        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        _ = await adapter.send(method: .get, path: "/auth-echo", headerFields: [.authorization: "bearer tok-abc"])
        _ = await adapter.send(method: .get, path: "/auth-echo")

        #expect(captured.value == ["bearer tok-abc", nil])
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
