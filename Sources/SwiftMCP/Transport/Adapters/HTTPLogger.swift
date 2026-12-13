#if Server
import Foundation
import Logging
import NIOConcurrencyHelpers
import NIOCore
import NIOHTTP1

/// A channel handler that logs both incoming and outgoing HTTP messages
/// It's unchecked Sendable because we use NIOLock for sequential access to request/response state
final class HTTPLogger: ChannelDuplexHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias InboundOut = HTTPServerRequestPart
    typealias OutboundIn = HTTPServerResponsePart
    typealias OutboundOut = HTTPServerResponsePart

    internal lazy var httpLogger = Logger(label: "com.cocoanetics.SwiftMCP.HTTP")
    internal lazy var sseLogger = Logger(label: "com.cocoanetics.SwiftMCP.SSE")
    internal let lock = NIOLock()

    // Track current request/response state
    internal var currentRequestHead: HTTPRequestHead?
    internal var currentRequestBody = ""
    internal var currentResponseHead: HTTPResponseHead?
    internal var currentResponseBody = ""
    internal var isSSEConnection = false

    internal static let redactedHeaderNames: Set<String> = [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie"
    ]

    internal static func formatHeaders(_ headers: HTTPHeaders) -> String {
        var result = ""
        for header in headers {
            let value = redactedHeaderNames.contains(header.name.lowercased()) ? "<redacted>" : header.value
            result += "\(header.name): \(value)\n"
        }
        return result
    }

    internal static func formatRequest(head: HTTPRequestHead, body: String) -> String {
        var log = "\(head.method) \(head.uri) HTTP/\(head.version.major).\(head.version.minor)\n"
        log += formatHeaders(head.headers)
        log += "\n"
        if !body.isEmpty {
            log += body + "\n"
        }
        return log
    }

    internal static func formatResponseHead(_ head: HTTPResponseHead) -> String {
        let httpVersion = "HTTP/\(head.version.major).\(head.version.minor)"
        var log = "\(httpVersion) \(head.status.code) \(head.status.reasonPhrase)\n"
        log += formatHeaders(head.headers)
        log += "\n"
        return log
    }

    internal static func formatResponse(head: HTTPResponseHead, body: String) -> String {
        var log = formatResponseHead(head)
        if !body.isEmpty {
            log += body + "\n"
        }
        return log
    }

    /// Log incoming requests and forward them to the next handler
    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let reqPart = unwrapInboundIn(data)

        lock.withLock {
            switch reqPart {
            case .head(let head):
                // Check if this is an SSE connection
                if head.uri.hasPrefix("/sse") || (head.uri.hasPrefix("/mcp") && head.method == .GET) {
                    isSSEConnection = true
                }

                // Log previous request if exists
                logCurrentRequest()

                currentRequestHead = head
                currentRequestBody = ""

            case .body(let buffer):
                if let str = buffer.getString(at: buffer.readerIndex, length: buffer.readableBytes) {
                    currentRequestBody += str
                }

            case .end:
                logCurrentRequest()
                currentRequestHead = nil
                currentRequestBody = ""
            }
        }

        context.fireChannelRead(data)
    }

    /// Log outgoing responses and forward them to the next handler
    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let resPart = unwrapOutboundIn(data)

        lock.withLock {
            switch resPart {
            case .head(let head):
                // For SSE connections, only log the initial response headers
                if isSSEConnection {
                    let log = Self.formatResponseHead(head)
                    sseLogger.info("Connection Established:\n\(log)")
                } else {
                    // Log previous response if exists
                    logCurrentResponse()
                    currentResponseHead = head
                    currentResponseBody = ""
                }

            case .body(let body):
                if case .byteBuffer(let buffer) = body {
                    if let str = buffer.getString(at: buffer.readerIndex, length: buffer.readableBytes) {
                        if isSSEConnection {
                            // For SSE, log each message immediately
                            sseLogger.trace("SSE: \(str)")
                        } else {
                            currentResponseBody += str
                        }
                    }
                }

            case .end:
                if !isSSEConnection {
                    logCurrentResponse()
                    currentResponseHead = nil
                    currentResponseBody = ""
                }
            }
        }

        context.write(data, promise: promise)
    }

    func flush(context: ChannelHandlerContext) {
        context.flush()
    }

    internal func logCurrentRequest() {
        guard let head = currentRequestHead else { return }
        let log = Self.formatRequest(head: head, body: currentRequestBody)
        httpLogger.trace("\(log)")
    }

    internal func logCurrentResponse() {
        guard let head = currentResponseHead else { return }
        let log = Self.formatResponse(head: head, body: currentResponseBody)
        httpLogger.trace("\(log)")
    }

    func handlerAdded(context: ChannelHandlerContext) {
        lock.withLock {
            currentRequestHead = nil
            currentRequestBody = ""
            currentResponseHead = nil
            currentResponseBody = ""
            isSSEConnection = false
        }
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        lock.withLock {
            // Log any pending messages
            logCurrentRequest()
            if !isSSEConnection {
                logCurrentResponse()
            }

            // Clear state
            currentRequestHead = nil
            currentRequestBody = ""
            currentResponseHead = nil
            currentResponseBody = ""
            isSSEConnection = false
        }
    }
}
#endif
