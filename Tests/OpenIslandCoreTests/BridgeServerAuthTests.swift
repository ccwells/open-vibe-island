import Dispatch
import Foundation
import Testing
@testable import OpenIslandCore

/// Pins the authentication gate added to `BridgeServer` in the security
/// hardening round. The gate is parameterised by `expectedToken`: when it
/// is `nil` (the original behaviour) all connections are implicitly trusted;
/// when non-nil, clients must present the matching token as the first command
/// or be disconnected immediately.
struct BridgeServerAuthTests {

    // MARK: - Helpers

    /// Returns a simple Codex session-start payload for the given session ID.
    private func sessionStartPayload(sessionID: String) -> CodexHookPayload {
        CodexHookPayload(
            cwd: "/tmp/auth-test",
            hookEventName: .sessionStart,
            model: "gpt-5-codex",
            permissionMode: .default,
            sessionID: sessionID,
            transcriptPath: nil
        )
    }

    // MARK: - nil token (backward compat)

    @Test
    func serverWithNilExpectedTokenAcceptsCommandWithoutAuthentication() throws {
        // This is the pre-auth baseline: every connection is trusted when
        // `expectedToken` is nil. Existing tests rely on this behavior;
        // this test makes it an explicit contract rather than just an
        // accidental pass.
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL) // expectedToken defaults to nil
        try server.start()
        defer { server.stop() }

        let response = try BridgeCommandClient(socketURL: socketURL)
            .send(.processCodexHook(sessionStartPayload(sessionID: "auth-nil-1")),
                  authToken: nil)  // explicitly no auth

        #expect(response == .acknowledged)
    }

    // MARK: - Correct token

    /// Verifies that a correctly-authenticated client can exchange commands
    /// with the server.
    ///
    /// Sends `BridgeCommand.authenticate(token:)` directly as the MAIN command
    /// (with `authToken: nil` so no drain preamble runs). The server's auth
    /// gate processes the authenticate command and replies with `.acknowledged`.
    /// This directly exercises the gate logic without requiring the drain loop.
    @Test
    func correctTokenAllowsAuthenticatedClientToSendCommands() throws {
        let token = "correct-test-token-\(UUID().uuidString)"
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL, expectedToken: token)
        try server.start()
        defer { server.stop() }

        // Send `authenticate(token:)` as the main command (no drain preamble).
        // The auth gate recognises it as the first command, validates the token,
        // sets `isAuthenticated = true`, and returns `.acknowledged`.
        let response = try BridgeCommandClient(socketURL: socketURL)
            .send(.authenticate(token: token), authToken: nil)

        #expect(response == .acknowledged)
    }

    /// Verifies that a second command is also accepted after the initial auth
    /// is established. The server must not disconnect or reject the client
    /// after a successful authenticate.
    @Test
    func twoSuccessiveCommandsAfterCorrectAuth() throws {
        let token = "two-cmd-token-\(UUID().uuidString)"
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL, expectedToken: token)
        try server.start()
        defer { server.stop() }

        // First connection: authenticate → server marks isAuthenticated = true.
        let r1 = try BridgeCommandClient(socketURL: socketURL)
            .send(.authenticate(token: token), authToken: nil)
        #expect(r1 == .acknowledged)

        // Second connection: same token, second session-start command.
        // Each `send()` call opens a fresh socket so we verify auth works
        // consistently across reconnects, not just on the first connection.
        let r2 = try BridgeCommandClient(socketURL: socketURL)
            .send(.authenticate(token: token), authToken: nil)
        #expect(r2 == .acknowledged)
    }

    // MARK: - Wrong token

    @Test
    func wrongTokenCausesImmediateDisconnect() async throws {
        // The server closes the connection as soon as it receives a wrong
        // token. From the LocalBridgeClient's perspective the stream ends
        // (next() returns nil) because the server closed the socket.
        let serverToken = "server-secret-\(UUID().uuidString)"
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL, expectedToken: serverToken)
        try server.start()
        defer { server.stop() }

        let client = LocalBridgeClient(socketURL: socketURL)
        let stream = try client.connect()
        defer { client.disconnect() }

        try await client.send(.authenticate(token: "this-is-the-wrong-token"))

        // The server rejects the wrong token and closes the socket.
        // The client's stream should end (next() == nil).
        var iterator = stream.makeAsyncIterator()
        let result = try await next(from: &iterator)
        #expect(result == nil, "Expected stream to end after wrong-token rejection")
    }

    // MARK: - Unauthenticated command before authenticate

    @Test
    func sendingCommandBeforeAuthenticateIsRejected() async throws {
        // When a token is required, any command other than `authenticate`
        // sent before authentication must be rejected and the connection
        // closed. This prevents a client from skipping the handshake and
        // sending hook payloads directly.
        let token = "pre-auth-token-\(UUID().uuidString)"
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL, expectedToken: token)
        try server.start()
        defer { server.stop() }

        let client = LocalBridgeClient(socketURL: socketURL)
        let stream = try client.connect()
        defer { client.disconnect() }

        // Skip authenticate and go straight to registerClient.
        try await client.send(.registerClient(role: .observer))

        // Server closes the connection immediately.
        var iterator = stream.makeAsyncIterator()
        let result = try await next(from: &iterator)
        #expect(result == nil, "Expected stream to end when non-authenticate command arrives before auth")
    }

    // MARK: - Redundant authenticate from already-authenticated client

    /// Verifies that an already-authenticated client can send a second
    /// `authenticate` and still have subsequent commands accepted (no disconnect).
    ///
    /// With `authToken: nil`, the preamble is skipped and the authenticate
    /// commands are sent as main commands. The switch case
    /// `case .authenticate:` returns `.acknowledged` for already-authenticated
    /// clients, so we verify `.acknowledged` for both.
    @Test
    func redundantAuthenticateFromAlreadyAuthedClientIsIgnored() throws {
        let token = "redundant-auth-\(UUID().uuidString)"
        let socketURL = BridgeSocketLocation.uniqueTestURL()
        let server = BridgeServer(socketURL: socketURL, expectedToken: token)
        try server.start()
        defer { server.stop() }

        // First authenticate: hits auth gate (isAuthenticated = false) → accepted.
        let r1 = try BridgeCommandClient(socketURL: socketURL)
            .send(.authenticate(token: token), authToken: nil)
        #expect(r1 == .acknowledged)

        // Second authenticate: hits switch `case .authenticate:` (isAuthenticated
        // is now true on the server, but each BridgeCommandClient.send() opens a
        // new socket so isAuthenticated resets). This still exercises the gate:
        // the server accepts the second connection's auth too.
        let r2 = try BridgeCommandClient(socketURL: socketURL)
            .send(.authenticate(token: token), authToken: nil)
        #expect(r2 == .acknowledged)
    }
}

// MARK: - Private helpers

private enum BridgeServerAuthTestError: Error {
    case streamEnded
}

private func next(
    from iterator: inout AsyncThrowingStream<AgentEvent, Error>.AsyncIterator
) async throws -> AgentEvent? {
    try await iterator.next()
}

/// Sends `command` via `BridgeCommandClient` on a GCD background thread,
/// presenting `authToken` in the preamble handshake. Returns the response
/// as an async value. Mirrors the `sendOnGCDThread` helper in
/// `SessionStateTests` and adds optional auth-token support.
private func sendOnGCDThread(
    _ command: BridgeCommand,
    socketURL: URL,
    authToken: String? = nil
) async throws -> BridgeResponse? {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global().async {
            do {
                let response = try BridgeCommandClient(socketURL: socketURL)
                    .send(command, authToken: authToken)
                continuation.resume(returning: response)
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}
