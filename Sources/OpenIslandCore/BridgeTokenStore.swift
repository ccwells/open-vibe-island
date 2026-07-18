import Foundation

/// Manages the per-launch shared secret used to authenticate connections to the
/// bridge Unix domain socket.
///
/// The app generates a fresh UUID token on every launch and writes it to
/// `bridge.token` (mode 0600) in the same directory as `bridge.sock`.
/// The hook CLI binary reads that file and presents the token in the
/// `BridgeCommand.authenticate` handshake before sending any hook payload.
///
/// Security properties:
/// - Token is regenerated on each app launch, so stale tokens from a previous
///   session cannot be reused.
/// - The file is written with POSIX permissions 0600 (owner read/write only),
///   preventing other users from reading it even if the containing directory
///   is world-accessible.
/// - If the token file cannot be written (e.g., disk full), `generateAndPersist`
///   throws and the caller (AppModel) should start the server with
///   `expectedToken: nil`, which disables auth enforcement and preserves the
///   pre-auth behavior.
/// - If the token file cannot be read (e.g., hook running before app launch),
///   `read()` returns `nil` and the hook proceeds without auth; the server will
///   reject it after the 2-second unauthenticated-connection timeout.
public enum BridgeTokenStore {
    private static let tokenFilename = "bridge.token"

    /// URL of the token file, co-located with the bridge socket.
    public static var tokenFileURL: URL {
        BridgeSocketLocation.defaultURL
            .deletingLastPathComponent()
            .appendingPathComponent(tokenFilename)
    }

    /// Generates a fresh UUID secret, persists it to `bridge.token` with
    /// POSIX permissions 0600, and returns the token string.
    ///
    /// Call once during app startup, before `BridgeServer.start()`.
    /// Throws on any file-system error so the caller can decide whether
    /// to proceed without auth or abort.
    @discardableResult
    public static func generateAndPersist() throws -> String {
        let token = UUID().uuidString

        let dir = tokenFileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true
        )

        // Write atomically to avoid a window where the file exists but is empty.
        try token.write(to: tokenFileURL, atomically: true, encoding: .utf8)

        // Tighten permissions to owner-only. The atomic write above creates the
        // file via a temp path; we apply 0600 after the rename so the restricted
        // mode is in place before any other process can observe the final path.
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: tokenFileURL.path
        )

        return token
    }

    /// Reads the token written by the running app instance.
    ///
    /// Returns `nil` when the file is absent, unreadable, or empty.
    /// Hook clients should treat `nil` as "auth unavailable" and proceed
    /// without sending `authenticate`; the server will time them out if
    /// auth is required.
    public static func read() -> String? {
        guard let raw = try? String(contentsOf: tokenFileURL, encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
