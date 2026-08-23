import Foundation
import Testing
@testable import OpenIslandCore

/// Pins the socket-path validation added to `BridgeSocketLocation` to prevent
/// a compromised agent process from redirecting the hook CLI to a socket
/// outside the user's home directory via `OPEN_ISLAND_SOCKET_PATH` /
/// `VIBE_ISLAND_SOCKET_PATH`.
struct BridgeSocketLocationTests {

    private var home: String { NSHomeDirectory() }

    // MARK: - isSafePath

    @Test
    func isSafePathReturnsTrueForDirectPathInHome() {
        #expect(BridgeSocketLocation.isSafePath(home + "/Library/Application Support/OpenIsland/bridge.sock"))
    }

    @Test
    func isSafePathReturnsTrueForSubdirectoryOfHome() {
        #expect(BridgeSocketLocation.isSafePath(home + "/tmp/my-test.sock"))
    }

    @Test
    func isSafePathReturnsTrueForExactHomeDirectory() {
        // Unusual but should not be rejected — equals home, not outside it.
        #expect(BridgeSocketLocation.isSafePath(home))
    }

    @Test
    func isSafePathReturnsFalseForSystemTmpPath() {
        // /tmp is accessible by all users on macOS — a rogue process could
        // create a socket there and intercept hook payloads.
        #expect(!BridgeSocketLocation.isSafePath("/tmp/attacker.sock"))
        #expect(!BridgeSocketLocation.isSafePath("/private/tmp/attacker.sock"))
    }

    @Test
    func isSafePathReturnsFalseForAbsolutePathOutsideHome() {
        #expect(!BridgeSocketLocation.isSafePath("/var/folders/evil.sock"))
        #expect(!BridgeSocketLocation.isSafePath("/etc/bridge.sock"))
    }

    @Test
    func isSafePathReturnsFalseForEmptyPath() {
        // An empty string is not within home.
        #expect(!BridgeSocketLocation.isSafePath(""))
    }

    @Test
    func isSafePathReturnsFalseForPathThatOnlyStartsWithHomePrefix() {
        // "/Users/charlie-evil" must not match for home = "/Users/charlie".
        // The guard requires the path to start with home + "/" (not just home).
        let homeSibling = home + "-extra/Library/bridge.sock"
        #expect(!BridgeSocketLocation.isSafePath(homeSibling))
    }

    // MARK: - currentURL honours OPEN_ISLAND_SOCKET_PATH

    @Test
    func currentURLHonorsEnvVarWhenPathIsInsideHome() {
        let safe = home + "/Library/Application Support/OpenIsland/custom.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: ["OPEN_ISLAND_SOCKET_PATH": safe]
        )
        #expect(url.path == safe)
    }

    @Test
    func currentURLIgnoresEnvVarWhenPathIsOutsideHome() {
        let unsafe = "/tmp/attacker.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: ["OPEN_ISLAND_SOCKET_PATH": unsafe]
        )
        // Must fall back to the default, not use the unsafe path.
        #expect(url.path != unsafe)
        #expect(url == BridgeSocketLocation.defaultURL)
    }

    @Test
    func currentURLIgnoresEmptyEnvVar() {
        let url = BridgeSocketLocation.currentURL(
            environment: ["OPEN_ISLAND_SOCKET_PATH": ""]
        )
        #expect(url == BridgeSocketLocation.defaultURL)
    }

    // MARK: - currentURL honours VIBE_ISLAND_SOCKET_PATH (legacy)

    @Test
    func currentURLHonorsLegacyEnvVarWhenPathIsInsideHome() {
        let safe = home + "/Library/Application Support/OpenIsland/legacy.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: ["VIBE_ISLAND_SOCKET_PATH": safe]
        )
        #expect(url.path == safe)
    }

    @Test
    func currentURLIgnoresLegacyEnvVarWhenPathIsOutsideHome() {
        let unsafe = "/tmp/vibe-attacker.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: ["VIBE_ISLAND_SOCKET_PATH": unsafe]
        )
        #expect(url == BridgeSocketLocation.defaultURL)
    }

    @Test
    func primaryEnvVarTakesPrecedenceOverLegacyEnvVar() {
        // When both are set and safe, the primary key wins.
        let primary = home + "/Library/Application Support/OpenIsland/primary.sock"
        let legacy = home + "/Library/Application Support/OpenIsland/legacy.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: [
                "OPEN_ISLAND_SOCKET_PATH": primary,
                "VIBE_ISLAND_SOCKET_PATH": legacy,
            ]
        )
        #expect(url.path == primary)
    }

    @Test
    func currentURLFallsBackToLegacyWhenPrimaryIsUnsafe() {
        // Primary path is outside home → ignored. Legacy path is inside home
        // → should be used.
        let unsafe = "/tmp/bad.sock"
        let safe = home + "/Library/Application Support/OpenIsland/good.sock"
        let url = BridgeSocketLocation.currentURL(
            environment: [
                "OPEN_ISLAND_SOCKET_PATH": unsafe,
                "VIBE_ISLAND_SOCKET_PATH": safe,
            ]
        )
        #expect(url.path == safe)
    }

    @Test
    func currentURLFallsBackToDefaultWhenBothEnvVarsAreUnsafe() {
        let url = BridgeSocketLocation.currentURL(
            environment: [
                "OPEN_ISLAND_SOCKET_PATH": "/tmp/bad1.sock",
                "VIBE_ISLAND_SOCKET_PATH": "/tmp/bad2.sock",
            ]
        )
        #expect(url == BridgeSocketLocation.defaultURL)
    }

    // MARK: - defaultURL

    @Test
    func defaultURLIsInsideHomeDirectory() {
        let path = BridgeSocketLocation.defaultURL.path
        #expect(path.hasPrefix(home + "/"))
        #expect(path.hasSuffix("/bridge.sock"))
    }

    // MARK: - uniqueTestURL

    @Test
    func uniqueTestURLProducesDifferentURLsOnEachCall() {
        let u1 = BridgeSocketLocation.uniqueTestURL()
        let u2 = BridgeSocketLocation.uniqueTestURL()
        #expect(u1 != u2)
    }

    @Test
    func uniqueTestURLPathFitsWithinSockaddrUnLimit() {
        // `sockaddr_un.sun_path` is 104 bytes on macOS. A test that creates a
        // real socket at this path would fail with `socketPathTooLong` if we
        // returned a path from FileManager.default.temporaryDirectory
        // (which can be > 104 chars). Verify the path stays within budget.
        let url = BridgeSocketLocation.uniqueTestURL()
        #expect(url.path.utf8.count < 104)
    }
}
