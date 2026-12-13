//
//  NIOHTTPServerAdapter.swift
//  SwiftMCP
//
//  The swift-nio adapter behind the ``MCPHTTPEngine`` seam: the listening socket,
//  the HTTP/1 pipeline, the per-connection read/write loops, and the `Channel`
//  liveness/close wiring. This is the *only* file in the HTTP/SSE server that
//  links the swift-nio server stack — the engine (`HTTPSSETransport`, routing,
//  sessions, SSE) is NIO-free. Swapping in Network.framework means writing a
//  sibling of this file, not touching the engine.
//

#if Server
import Foundation
import Logging
@preconcurrency import NIOCore
import NIOFoundationCompat
import NIOHTTP1
import NIOHTTPTypes
import NIOHTTPTypesHTTP1
import NIOPosix
import HTTPTypes

/// Owns the listening socket and event-loop group, and drives inbound requests
/// into the ``MCPHTTPEngine``.
final class NIOHTTPServerAdapter: @unchecked Sendable {
    private let engine: any MCPHTTPEngine
    private let logger: Logger
    private let group: EventLoopGroup
    private var channel: Channel?

    init(engine: any MCPHTTPEngine, logger: Logger) {
        self.engine = engine
        self.logger = logger
        self.group = MultiThreadedEventLoopGroup(numberOfThreads: System.coreCount)
    }

    /// Bind the listener and return the actually-bound port (resolving an
    /// ephemeral `0`). The caller (engine) records it as its public `port`.
    func start() async throws -> Int {
        let engine = self.engine
        let logger = self.logger
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.backlog, value: 256)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.configureHTTPServerPipeline().flatMap {
                    channel.pipeline.addHandler(HTTPLogger())
                }.flatMap {
                    // Reject malformed HTTP/1 Host headers and mismatched absolute-form
                    // request targets (RFC 9112 §3.2) before HTTP1ToHTTPServerCodec lifts
                    // Host into `:authority`.
                    channel.pipeline.addHandler(HTTP1RequestTargetAndHostValidator())
                }.flatMap {
                    // Translate NIO's HTTP/1 request/response parts to and from
                    // swift-http-types so the channel handler works in
                    // HTTPRequest / HTTPResponse / HTTPFields directly.
                    channel.pipeline.addHandler(HTTP1ToHTTPServerCodec(secure: false))
                }.flatMap {
                    channel.pipeline.addHandler(NIOHTTPChannelHandler(engine: engine, logger: logger))
                }
            }
            .childChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.maxMessagesPerRead, value: 16)
            .childChannelOption(ChannelOptions.allowRemoteHalfClosure, value: true)

        do {
            let channel = try await bootstrap.bind(host: engine.configuredHost, port: engine.configuredPort).get()
            self.channel = channel
            let boundPort = channel.localAddress?.port ?? engine.configuredPort
            logger.info("Server started and listening on \(engine.configuredHost):\(boundPort)")

            channel.closeFuture.whenComplete { [logger] result in
                switch result {
                case .success:
                    logger.info("Server channel closed normally")
                case .failure(let error):
                    logger.error("Server channel closed with error: \(error)")
                }
            }
            return boundPort
        } catch {
            // The group was created in `init`; a failed bind is the only path
            // on which nobody will ever call `shutdown()`, and each leaked
            // group is `System.coreCount` threads plus a kqueue descriptor.
            try? await shutdown()
            switch error {
            case let ioError as IOError:
                throw bindingError(for: ioError, host: engine.configuredHost, port: engine.configuredPort)
            default:
                logger.error("Server error: \(error)")
                throw TransportError.bindingFailed(error.localizedDescription)
            }
        }
    }

    /// Suspends until the listening channel closes.
    func waitUntilClosed() async throws {
        try await channel?.closeFuture.get()
    }

    /// Shut the listener down. Closing the group closes the listening channel,
    /// which completes `waitUntilClosed()`.
    func shutdown() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            group.shutdownGracefully { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    private func bindingError(for error: IOError, host: String, port: Int) -> TransportError {
        let errorMessage: String
        switch error.errnoCode {
        case EADDRINUSE:
            errorMessage = "Port \(port) is already in use. "
                + "Please choose a different port or ensure no other service is using this port."
        case EACCES:
            errorMessage = "Permission denied to bind to port \(port). This port may require elevated privileges."
        case EADDRNOTAVAIL:
            errorMessage = "The address \(host) is not available for binding."
        default:
            errorMessage = "Failed to bind to \(host):\(port). Error: \(error.localizedDescription)"
        }
        logger.error("\(errorMessage)")
        return TransportError.bindingFailed(errorMessage)
    }
}

/// Validates RFC 9112 §3.2 `Host` header and absolute-form request-target invariants on raw
/// HTTP/1 `HTTPRequestHead` values before `HTTP1ToHTTPServerCodec` normalizes them.
///
/// Answers `400 Bad Request` and closes the connection when a request carries:
/// - no `Host` header field on HTTP/1.1 (HTTP/1.0 without `Host` stays allowed),
/// - more than one `Host` header field,
/// - an empty `Host` header field, or
/// - an absolute-form request target (`scheme://authority/...`) whose authority differs
///   (case-insensitively) from `Host`.
final class HTTP1RequestTargetAndHostValidator: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias InboundOut = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    /// Terminal latch set once a 400 close has started, so pipelined requests arriving in the
    /// same read buffer never slip past to downstream handlers before the channel closes.
    private var isClosing = false

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !isClosing else {
            return
        }
        let part = unwrapInboundIn(data)
        switch part {
        case .head(let head):
            if let reason = Self.validationFailureReason(for: head) {
                isClosing = true
                writeBadRequestAndClose(reason: reason, context: context)
                return
            }
            context.fireChannelRead(data)

        case .body, .end:
            context.fireChannelRead(data)
        }
    }

    internal static func validationFailureReason(for head: HTTPRequestHead) -> String? {
        let hostValues = head.headers["Host"]
        if head.version == .http1_1 && hostValues.isEmpty {
            return "Missing Host header on HTTP/1.1 request."
        }
        if hostValues.count > 1 {
            return "Multiple Host headers are not allowed."
        }
        if let firstHost = hostValues.first,
           firstHost.trimmingCharacters(in: .whitespaces).isEmpty {
            return "Empty Host header is not allowed."
        }
        if let targetAuthority = absoluteFormAuthority(from: head.uri) {
            guard let firstHost = hostValues.first else {
                return "Absolute-form request target requires a matching Host header."
            }
            let normalizedHost = firstHost.trimmingCharacters(in: .whitespaces).lowercased()
            if targetAuthority.lowercased() != normalizedHost {
                return "Request target authority does not match Host header."
            }
        }
        return nil
    }

    /// Extracts the authority component from an absolute-form request target (`scheme://authority...`),
    /// returning `nil` for origin-form (`/path`) and asterisk-form (`*`) targets.
    internal static func absoluteFormAuthority(from uri: String) -> String? {
        guard let schemeRange = uri.range(of: "://") else {
            return nil
        }
        let scheme = uri[..<schemeRange.lowerBound]
        guard let first = scheme.utf8.first,
              (first >= 0x41 && first <= 0x5A) || (first >= 0x61 && first <= 0x7A) else {
            return nil
        }
        let validScheme = scheme.utf8.allSatisfy { byte in
            (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
                || (byte >= 0x30 && byte <= 0x39)
                || byte == 0x2B // +
                || byte == 0x2D // -
                || byte == 0x2E // .
        }
        guard validScheme else { return nil }

        let remainder = uri[schemeRange.upperBound...]
        if let end = remainder.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            return String(remainder[..<end])
        }
        return String(remainder)
    }

    private func writeBadRequestAndClose(reason: String, context: ChannelHandlerContext) {
        let bodyBytes = Array(reason.utf8)
        var headers = HTTPHeaders()
        headers.add(name: "Content-Type", value: "text/plain; charset=utf-8")
        headers.add(name: "Content-Length", value: "\(bodyBytes.count)")
        headers.add(name: "Connection", value: "close")
        let responseHead = HTTPResponseHead(version: .http1_1, status: .badRequest, headers: headers)

        var buffer = context.channel.allocator.buffer(capacity: bodyBytes.count)
        buffer.writeBytes(bodyBytes)

        let channel = context.channel
        context.write(wrapOutboundOut(.head(responseHead)), promise: nil)
        context.write(wrapOutboundOut(.body(.byteBuffer(buffer))), promise: nil)
        let closeFuture = context.writeAndFlush(wrapOutboundOut(.end(nil)))
        closeFuture.whenComplete { _ in
            channel.close(promise: nil)
        }
    }
}

/// The per-connection NIO channel handler: parses HTTP/1 request parts into an
/// `HTTPRequest` + an `AsyncStream<Data>` body, hands them to ``MCPHTTPEngine``,
/// and writes the ``EngineResponse`` back — buffered, or drained chunk-by-chunk
/// for SSE (one flush per event).
final class NIOHTTPChannelHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTPRequestPart
    typealias OutboundOut = HTTPResponsePart

    private var requestState: RequestState = .idle
    /// Increments per request head; lets the post-response check recognize
    /// whether a `.streaming` state still belongs to *its* request or to a
    /// pipelined successor.
    private var requestGeneration = 0
    private let engine: any MCPHTTPEngine
    private let logger: Logger

    init(engine: any MCPHTTPEngine, logger: Logger) {
        self.engine = engine
        self.logger = logger
    }

    func channelInactive(context: ChannelHandlerContext) {
        abortInFlightRequestBody()
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        abortInFlightRequestBody()
        context.close(promise: nil)
    }

    /// Ends a mid-request body stream when the connection dies. Without this,
    /// a handler consuming an upload would wait for the next chunk forever —
    /// leaking the handler task and everything it holds open.
    private func abortInFlightRequestBody() {
        if case .streaming(_, let body, _) = requestState {
            body.abort()
        }
        requestState = .idle
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let channelEvent = event as? ChannelEvent, channelEvent == .inputClosed {
            context.close(promise: nil)
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let requestPart = unwrapInboundIn(data)

        switch (requestPart, requestState) {

        // HEAD — create stream and dispatch handler immediately
        case (.head(let head), _):
            let sizeLimit = engine.maxBodySize(for: head)
            if let contentLength = head.headerFields[.contentLength],
               let length = Int(contentLength), length > sizeLimit {
                logger.warning("Rejecting request with Content-Length \(length) > max \(sizeLimit)")
                rejectOversizedRequest(context: context, limit: sizeLimit)
                requestState = .rejected
                return
            }

            // Watermarked handoff: pausing reads when the consumer lags lets
            // TCP flow control push back on the sender, instead of a fast
            // upload with a slow downstream (e.g. Drive) queueing the entire
            // body in memory.
            let channel = context.channel
            let body = InboundBodyBuffer(
                pauseReads: {
                    channel.setOption(ChannelOptions.autoRead, value: false).whenComplete { _ in }
                },
                resumeReads: {
                    channel.setOption(ChannelOptions.autoRead, value: true).whenComplete { _ in
                        channel.read()
                    }
                }
            )
            requestState = .streaming(head: head, body: body, bytesWritten: 0)
            requestGeneration &+= 1
            dispatchRoute(context: context, head: head, body: body)

        // BODY — append chunk to the buffer
        case (.body(let buffer), .streaming(let head, let body, let bytesWritten)):
            let sizeLimit = engine.maxBodySize(for: head)
            let newTotal = bytesWritten + buffer.readableBytes
            guard newTotal <= sizeLimit else {
                logger.warning("Rejecting request: body size \(newTotal) > max \(sizeLimit)")
                body.abort()
                rejectOversizedRequest(context: context, limit: sizeLimit)
                requestState = .rejected
                return
            }
            if let bytes = buffer.getBytes(at: buffer.readerIndex, length: buffer.readableBytes) {
                body.append(Data(bytes))
            }
            requestState = .streaming(head: head, body: body, bytesWritten: newTotal)

        // END — finish the stream
        case (.end, .streaming(_, let body, _)):
            defer { requestState = .idle }
            body.finish()

        // Rejection / unexpected states
        case (.body, .rejected), (.end, .rejected):
            if case .end = requestPart { requestState = .idle }
        case (.body, _):
            logger.warning("Received unexpected body without a valid head")
        case (.end, .idle):
            logger.warning("Received end without prior request state")
        }
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        context.flush()
    }

    // MARK: - Dispatch

    private func dispatchRoute(context: ChannelHandlerContext, head: HTTPRequest, body: InboundBodyBuffer) {
        let channel = context.channel
        let engine = self.engine
        let generation = requestGeneration
        Task {
            let response = await engine.handle(head: head, bodyStream: body.stream)
            // An aborted body means the channel-read layer owns the
            // connection: it already answered (413 oversize) or the peer is
            // gone. Writing a second response for the same request trips
            // NIO's pipeline handler `fatalError` and kills the process.
            guard !body.wasAborted else {
                // The discarded response may carry an SSE stream the engine
                // already opened (and, for a general stream, promoted to the
                // session's primary). Nothing will ever drain or bind it, so
                // hand it back for reconciliation instead of leaking a
                // routable-looking stream that black-holes routed sends.
                await Self.reconcileDiscardedResponse(response, engine: engine)
                return
            }
            await self.writeEngineResponse(response, to: channel, engine: engine)
            // A handler that responded without consuming its body to the end
            // leaves the connection unresynchronizable (and, with reads
            // paused at the watermark, wedged). Close it — but only when the
            // streaming state still belongs to this request, not a pipelined
            // successor.
            channel.eventLoop.execute {
                if case .streaming = self.requestState, self.requestGeneration == generation {
                    self.abortInFlightRequestBody()
                    channel.close(promise: nil)
                }
            }
        }
    }

    /// Reconcile the engine's SSE state for a response that is being discarded
    /// unwritten. Registering the (already dead) connection makes the engine's
    /// liveness guard reject it and start the stream's retention clock, so the
    /// stream — and any primary-general claim it holds — expires normally
    /// instead of surviving as an undrained, never-expiring black hole.
    private static func reconcileDiscardedResponse(
        _ response: EngineResponse,
        engine: any MCPHTTPEngine
    ) async {
        guard case .sse(_, let registration) = response.body, let registration else { return }
        if let token = await engine.registerConnection(DeadSSEConnection(), for: registration) {
            await engine.connectionDisconnected(token)
        }
    }

    private func writeEngineResponse(
        _ response: EngineResponse,
        to channel: Channel,
        engine: any MCPHTTPEngine
    ) async {
        switch response.body {
        case .buffered(let data):
            let fields = HTTPResponseDefaults.buffered(response.headerFields, bodyLength: data?.count)
            let head = HTTPResponse(status: response.status, headerFields: fields)
            channel.write(HTTPResponsePart.head(head), promise: nil)
            if let data, !data.isEmpty {
                channel.write(HTTPResponsePart.body(channel.allocator.buffer(data: data)), promise: nil)
            }
            channel.writeAndFlush(HTTPResponsePart.end(nil), promise: nil)

        case .sse(let stream, let registration):
            // SSE: write the head immediately so the client can start consuming,
            // bind the live connection, then drain — flushing per event.
            let fields = HTTPResponseDefaults.streaming(response.headerFields)
            let head = HTTPResponse(status: response.status, headerFields: fields)
            channel.writeAndFlush(HTTPResponsePart.head(head), promise: nil)

            if let registration {
                let connection = NIOSSEConnection(channel: channel)
                if let token = await engine.registerConnection(connection, for: registration) {
                    channel.closeFuture.whenComplete { _ in
                        Task { await engine.connectionDisconnected(token) }
                    }
                }
            }

            for await chunk in stream {
                // Await each write. Fire-and-forget writes let a fast producer
                // queue an entire large body in the channel's outbound buffer
                // while a slow client drains it — memory grows by the full
                // response size — and writes to a closed channel fail silently,
                // so the loop would keep pulling the rest of the stream into a
                // dead connection. A failed write stops the pull, which is what
                // carries backpressure (and client aborts) to the producer.
                let buffer = channel.allocator.buffer(data: chunk)
                do {
                    try await channel.writeAndFlush(HTTPResponsePart.body(buffer)).get()
                } catch {
                    // A failed write means this response can no longer reach
                    // the client — but not necessarily that the socket died
                    // (a pipeline or encoder state error fails the write and
                    // leaves the connection open). Close it so the client
                    // reconnects and `closeFuture` reconciles the engine's
                    // stream state; returning without closing leaves an
                    // ESTABLISHED connection whose stream nobody drains, and
                    // every later send "succeeds" into that void. Gated on
                    // liveness: a write that failed because the channel (or
                    // its event loop) is already going down needs no close.
                    if channel.isActive {
                        channel.close(promise: nil)
                    }
                    return
                }
            }

            channel.writeAndFlush(HTTPResponsePart.end(nil), promise: nil)
        }
    }

    // MARK: - Oversize rejection

    private func rejectOversizedRequest(context: ChannelHandlerContext, limit: Int) {
        let reply = HTTPResponseDefaults.oversizedBody(limit: limit)
        let head = HTTPResponse(status: reply.status, headerFields: reply.headerFields)
        let body = context.channel.allocator.buffer(data: reply.body)
        context.channel.write(HTTPResponsePart.head(head), promise: nil)
        context.channel.write(HTTPResponsePart.body(body), promise: nil)
        context.channel.writeAndFlush(HTTPResponsePart.end(nil), promise: nil)
        context.close(promise: nil)
    }
}

/// An ``SSEConnection`` backed by a live NIO `Channel`.
final class NIOSSEConnection: SSEConnection {
    private let channel: Channel
    init(channel: Channel) { self.channel = channel }
    var isConnected: Bool { channel.isActive }
    func terminate() { channel.close(promise: nil) }
}

/// A never-connected ``SSEConnection``, used to reconcile SSE streams whose
/// response was discarded before any connection could bind.
final class DeadSSEConnection: SSEConnection {
    init() {}
    var isConnected: Bool { false }
    func terminate() {}
}
#endif
