#if Server
import Testing
import Foundation
import HTTPTypes
@testable import SwiftMCP

@Suite("HTTPSSETransport requestGate")
struct RequestGateTests {

    private func jsonHeaders() -> HTTPFields {
        [.accept: "application/json, text/event-stream", .contentType: "application/json"]
    }

    private func bufferedText(_ exchange: InMemoryHTTPServerAdapter.Exchange) -> String {
        guard case .buffered(let data?) = exchange.body else { return "" }
        return String(bytes: data, encoding: .utf8) ?? ""
    }

    @Test("Gate rejection short-circuits POST /mcp, DELETE /mcp, OPTIONS /mcp, and custom routes")
    func gateRejectionShortCircuitsAllRoutes() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        let customRouteCalled = HTTPTransportBox(false)
        transport.addRoute(.get, "/custom", handler: { _ in
            customRouteCalled.value = true
            return HTTPRouteResponse(status: .ok, body: Data("custom-ok".utf8))
        })

        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        // Create a real session first while the gate is unset so DELETE /mcp
        // would otherwise succeed and remove it.
        let initBody = try HTTPTransportTestHelpers.encode(HTTPTransportTestHelpers.initializeRequest())
        let initExchange = await adapter.send(
            method: .post, path: "/mcp", headerFields: jsonHeaders(), body: initBody
        )
        #expect(initExchange.status == .ok)
        let sessionID = try #require(initExchange.headerFields[.mcpSessionID])
        let initialSessionCount = await transport.sessionManager.sessionIDs.count

        // Install a gate that rejects every request.
        transport.requestGate = { _ in
            EngineResponse(
                status: .unauthorized,
                headerFields: [.contentType: "text/plain; charset=utf-8"],
                body: .buffered(Data("Gate rejected.".utf8))
            )
        }

        let post = await adapter.send(
            method: .post, path: "/mcp", headerFields: jsonHeaders(), body: initBody
        )
        #expect(post.status == .unauthorized)
        #expect(bufferedText(post) == "Gate rejected.")
        #expect(await transport.sessionManager.sessionIDs.count == initialSessionCount)

        let delete = await adapter.send(
            method: .delete, path: "/mcp", headerFields: [.mcpSessionID: sessionID]
        )
        #expect(delete.status == .unauthorized)
        #expect(bufferedText(delete) == "Gate rejected.")
        #expect(await transport.sessionManager.sessionIDs.count == initialSessionCount)

        let options = await adapter.send(method: .options, path: "/mcp")
        #expect(options.status == .unauthorized)
        #expect(bufferedText(options) == "Gate rejected.")

        let custom = await adapter.send(method: .get, path: "/custom")
        #expect(custom.status == .unauthorized)
        #expect(bufferedText(custom) == "Gate rejected.")
        #expect(customRouteCalled.value == false)
    }

    @Test("Gate runs before allowedOrigins check")
    func gateRunsBeforeAllowedOrigins() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        transport.allowedOrigins = ["https://allowed.example"]
        transport.requestGate = { _ in
            EngineResponse(
                status: .misdirectedRequest,
                headerFields: [.contentType: "text/plain; charset=utf-8"],
                body: .buffered(Data("Gate first.".utf8))
            )
        }
        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        var headers = jsonHeaders()
        headers[.origin] = "https://evil.example"
        let body = try HTTPTransportTestHelpers.encode(HTTPTransportTestHelpers.initializeRequest())
        let exchange = await adapter.send(method: .post, path: "/mcp", headerFields: headers, body: body)

        #expect(exchange.status == .misdirectedRequest)
        #expect(bufferedText(exchange) == "Gate first.")
    }

    @Test("Nil gate result routes normally across MCP, OPTIONS, and custom routes")
    func nilGateResultRoutesNormally() async throws {
        let transport = HTTPSSETransport(server: Calculator())
        transport.addRoute(.get, "/custom", handler: { _ in
            HTTPRouteResponse(status: .ok, body: Data("custom-ok".utf8))
        })
        let inspectedCount = HTTPTransportBox(0)
        transport.requestGate = { _ in
            inspectedCount.modify { $0 += 1 }
            return nil
        }

        let adapter = InMemoryHTTPServerAdapter(engine: transport)

        let initBody = try HTTPTransportTestHelpers.encode(HTTPTransportTestHelpers.initializeRequest())
        let post = await adapter.send(
            method: .post, path: "/mcp", headerFields: jsonHeaders(), body: initBody
        )
        #expect(post.status == .ok)
        let sessionID = try #require(post.headerFields[.mcpSessionID])

        let options = await adapter.send(method: .options, path: "/mcp")
        #expect(options.status == .ok)

        let custom = await adapter.send(method: .get, path: "/custom")
        #expect(custom.status == .ok)
        #expect(bufferedText(custom) == "custom-ok")

        let delete = await adapter.send(
            method: .delete, path: "/mcp", headerFields: [.mcpSessionID: sessionID]
        )
        #expect(delete.status == .noContent)

        #expect(inspectedCount.value == 4)
    }
}
#endif
