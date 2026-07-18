import Foundation
import Testing
@testable import OpenIslandCore

/// Pins the contract for `BridgeTokenStore` — the per-launch secret that
/// authenticates hook clients against the bridge server.
struct BridgeTokenStoreTests {

    // MARK: - Helpers

    /// Returns a fresh temporary URL scoped to this test run. The caller is
    /// responsible for cleanup via `defer { try? FileManager.default.removeItem(at: url) }`.
    private func tempTokenURL() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("open-island-token-test-\(UUID().uuidString)")
            .appendingPathExtension("token")
    }

    // MARK: - generateAndPersist

    @Test
    func generateAndPersistWritesNonEmptyUUIDString() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        let token = try BridgeTokenStore.generateAndPersist(at: url)

        #expect(!token.isEmpty)
        // Every token must be a valid UUID so it cannot be empty or trivially
        // guessable.
        #expect(UUID(uuidString: token) != nil)
    }

    @Test
    func generateAndPersistCreatesFileAtSpecifiedURL() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        try BridgeTokenStore.generateAndPersist(at: url)

        #expect(FileManager.default.fileExists(atPath: url.path))
    }

    @Test
    func generateAndPersistAppliesOwnerOnlyPermissions() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        try BridgeTokenStore.generateAndPersist(at: url)

        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        let permissions = attributes[.posixPermissions] as? Int
        // 0o600 = owner read+write, no group or other bits.
        #expect(permissions == 0o600)
    }

    @Test
    func generateAndPersistYieldsDifferentTokenOnEachCall() throws {
        let url1 = tempTokenURL()
        let url2 = tempTokenURL()
        defer {
            try? FileManager.default.removeItem(at: url1)
            try? FileManager.default.removeItem(at: url2)
        }

        let t1 = try BridgeTokenStore.generateAndPersist(at: url1)
        let t2 = try BridgeTokenStore.generateAndPersist(at: url2)

        // Two successive calls must not produce the same secret — otherwise a
        // logged or cached token from a previous session could re-authenticate.
        #expect(t1 != t2)
    }

    @Test
    func generateAndPersistCreatesIntermediateDirectories() throws {
        let nested = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("oi-test-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("deep", isDirectory: true)
            .appendingPathComponent("bridge.token")
        defer {
            let topDir = nested.deletingLastPathComponent().deletingLastPathComponent()
            try? FileManager.default.removeItem(at: topDir)
        }

        // The parent directories do not exist yet — generateAndPersist must
        // create them.
        try BridgeTokenStore.generateAndPersist(at: nested)
        #expect(FileManager.default.fileExists(atPath: nested.path))
    }

    // MARK: - read

    @Test
    func readRoundTripsTokenWrittenByGenerateAndPersist() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        let written = try BridgeTokenStore.generateAndPersist(at: url)
        let read = BridgeTokenStore.read(from: url)

        #expect(read == written)
    }

    @Test
    func readReturnsNilWhenFileIsAbsent() {
        let url = tempTokenURL()  // never written
        #expect(BridgeTokenStore.read(from: url) == nil)
    }

    @Test
    func readReturnsNilWhenFileIsEmpty() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        // Write an empty file — simulates a write that was interrupted before
        // any bytes landed.
        try Data().write(to: url)

        #expect(BridgeTokenStore.read(from: url) == nil)
    }

    @Test
    func readReturnsNilWhenFileContainsOnlyWhitespace() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        try "  \n\t  ".write(to: url, atomically: true, encoding: .utf8)

        #expect(BridgeTokenStore.read(from: url) == nil)
    }

    @Test
    func readTrimsLeadingAndTrailingWhitespace() throws {
        let url = tempTokenURL()
        defer { try? FileManager.default.removeItem(at: url) }

        let token = "AABBCCDD-1234-5678-90AB-CCDDEEFF0011"
        try "  \(token)\n".write(to: url, atomically: true, encoding: .utf8)

        #expect(BridgeTokenStore.read(from: url) == token)
    }
}
