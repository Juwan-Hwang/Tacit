import Foundation
import XCTest

import Tacit

// MARK: - Helpers

/// Host secret storage kept in memory, standing in for the Keychain.
/// It can be shared between engine instances to simulate an app restart.
/// Its state is guarded by `lock`, hence `@unchecked Sendable`.
final class MemorySecretStorage: ForeignSecretStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return items.count
    }

    func storeSecret(key: String, value: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        items[key] = value
    }

    func loadSecret(key: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return items[key]
    }

    func deleteSecret(key: String) throws {
        lock.lock()
        defer { lock.unlock() }
        items.removeValue(forKey: key)
    }
}

/// Secret storage whose every call fails, as a locked or broken Keychain would.
final class FailingSecretStorage: ForeignSecretStorage {
    func storeSecret(key: String, value: Data) throws {
        throw TacitFfiError.Io("keychain unavailable")
    }

    func loadSecret(key: String) throws -> Data? {
        throw TacitFfiError.Io("keychain unavailable")
    }

    func deleteSecret(key: String) throws {
        throw TacitFfiError.Io("keychain unavailable")
    }
}

/// Collects the JSON events Tacit delivers through `ForeignEventListener`.
/// Its state is guarded by `lock`, hence `@unchecked Sendable`.
final class RecordingListener: ForeignEventListener, @unchecked Sendable {
    private let lock = NSLock()
    private var received: [String] = []

    var events: [String] {
        lock.lock()
        defer { lock.unlock() }
        return received
    }

    func onEvent(eventJson: String) {
        lock.lock()
        defer { lock.unlock() }
        received.append(eventJson)
    }
}

private let syncTimeout: TimeInterval = 30

private func memoryEngine() throws -> TacitEngine {
    try TacitEngine.openWithKeyStorage(storePath: "", keyStorage: .ephemeralInMemory)
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func text(_ engine: TacitEngine, _ doc: String, _ block: String) -> String? {
    guard let bytes = try? engine.ffiGetBlockContent(docId: doc, blockId: block) else {
        return nil
    }
    return String(data: bytes, encoding: .utf8)
}

private func networkConfig(
    listen: String = "127.0.0.1:0",
    relayAddr: String? = nil,
    relayCertDerHex: String? = nil,
    relaySecretHex: String? = nil
) -> FfiNetworkConfig {
    FfiNetworkConfig(
        listenAddr: listen,
        groupId: "swift-test-group",
        relayAddr: relayAddr,
        relayCertDerHex: relayCertDerHex,
        relaySecretHex: relaySecretHex,
        ble: nil,
        sms: nil
    )
}

/// Polls `condition` every 50 ms until it holds or `timeout` passes.
private func waitUntil(
    _ what: String,
    timeout: TimeInterval = syncTimeout,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ condition: () throws -> Bool
) throws {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if try condition() {
            return
        }
        Thread.sleep(forTimeInterval: 0.05)
    }
    XCTFail("timed out waiting for: \(what)", file: file, line: line)
}

/// Asserts that `body` throws a `TacitFfiError` accepted by `matches`.
private func assertTacitError<T>(
    _ body: @autoclosure () throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ matches: (TacitFfiError) -> Bool
) {
    do {
        _ = try body()
        XCTFail("expected a TacitFfiError, call succeeded", file: file, line: line)
    } catch let error as TacitFfiError {
        XCTAssertTrue(matches(error), "unexpected error: \(error)", file: file, line: line)
    } catch {
        XCTFail("expected a TacitFfiError, got \(error)", file: file, line: line)
    }
}

private func isConfig(_ error: TacitFfiError) -> Bool {
    if case .Config = error { return true }
    return false
}

private func isCrypto(_ error: TacitFfiError) -> Bool {
    if case .Crypto = error { return true }
    return false
}

// MARK: - Opening a node

final class OpenNodeTests: XCTestCase {
    func testOpenInMemoryEngineHasDeviceIdentity() throws {
        let engine = try memoryEngine()
        let info = try XCTUnwrap(engine.ffiGetDevicePublicInfo())
        XCTAssertEqual(info.verifyingKey.count, 32)
        XCTAssertEqual(info.staticPublic.count, 32)
        // The peer id is derived from the device key; it is the same through both calls.
        XCTAssertFalse(info.peerId.isEmpty)
        XCTAssertEqual(engine.ffiPeerId(), info.peerId)

        let status = try engine.ffiGetSyncStatus()
        XCTAssertEqual(status.pendingActions, 0)
        XCTAssertEqual(status.onlinePeers, 0)
        XCTAssertNil(try engine.ffiNetworkStatus(), "network not started yet")
        XCTAssertEqual(try engine.ffiTrustedDevices(), [])
        XCTAssertEqual(try engine.ffiGroupKeyEpoch(), 0)
    }

    func testTwoEnginesHaveDistinctIdentities() throws {
        let a = try memoryEngine()
        let b = try memoryEngine()
        XCTAssertNotEqual(a.ffiPeerId(), b.ffiPeerId())
    }

    func testEngineWithoutIdentityWorksLocally() throws {
        let engine = try TacitEngine.open(storePath: "", peerId: "1")
        XCTAssertNil(engine.ffiGetDevicePublicInfo())
        XCTAssertEqual(engine.ffiPeerId(), "1")
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        XCTAssertEqual(try engine.ffiOpenDocument(docId: "d").kind, "note")
    }

    func testHostSecretStorageKeepsIdentityAndDataAcrossRestart() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tacit-swift-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("tacit.db").path
        let keychain = MemorySecretStorage()

        var peerId = ""
        do {
            let engine = try TacitEngine.openWithSecretStorage(storePath: path, storage: keychain)
            peerId = engine.ffiPeerId()
            XCTAssertEqual(keychain.count, 1, "device key stored through the Swift callback")
            try engine.ffiCreateDocument(docId: "notes", kind: "note")
            try engine.ffiCreateBlock(docId: "notes", blockId: "b", kind: "text")
            try engine.ffiApplyUserEdit(docId: "notes", blockId: "b", editBytes: Data("persisted".utf8))
            XCTAssertGreaterThanOrEqual(try engine.ffiFlush(), 1)
        }

        let reopened = try TacitEngine.openWithSecretStorage(storePath: path, storage: keychain)
        XCTAssertEqual(reopened.ffiPeerId(), peerId, "same device identity after restart")
        XCTAssertEqual(text(reopened, "notes", "b"), "persisted")
    }

    func testEventListenerReceivesJsonEvents() throws {
        let engine = try memoryEngine()
        let listener = RecordingListener()
        engine.registerForeignListener(listener: listener)
        try engine.ffiNotifyNetworkChanged(online: false, netType: "offline")
        try waitUntil("an event is delivered", timeout: 5) { !listener.events.isEmpty }
        for json in listener.events {
            let object = try JSONSerialization.jsonObject(with: Data(json.utf8))
            XCTAssertTrue(object is [String: Any], "event is a JSON object: \(json)")
        }
    }
}

// MARK: - Writing and reading data

final class DataTests: XCTestCase {
    func testCreateDocumentAndBlocks() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "doc1", kind: "note")
        let empty = try engine.ffiOpenDocument(docId: "doc1")
        XCTAssertEqual(empty.docId, "doc1")
        XCTAssertEqual(empty.kind, "note")
        XCTAssertEqual(empty.blockIds, [])

        try engine.ffiCreateBlock(docId: "doc1", blockId: "intro", kind: "text")
        try engine.ffiCreateBlock(docId: "doc1", blockId: "tasks", kind: "todo")
        let view = try engine.ffiOpenDocument(docId: "doc1")
        XCTAssertEqual(Set(view.blockIds), ["intro", "tasks"])
        XCTAssertFalse(view.frontierJson.isEmpty)
    }

    func testTextEditsAppendUtf8() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        try engine.ffiCreateBlock(docId: "d", blockId: "t", kind: "text")
        try engine.ffiApplyUserEdit(docId: "d", blockId: "t", editBytes: Data("hello".utf8))
        try engine.ffiApplyUserEdit(docId: "d", blockId: "t", editBytes: Data(", 世界 👋".utf8))
        XCTAssertEqual(text(engine, "d", "t"), "hello, 世界 👋")
    }

    func testTodoItemsRenderAsJsonArray() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        try engine.ffiCreateBlock(docId: "d", blockId: "todo", kind: "todo")
        try engine.ffiApplyUserEdit(docId: "d", blockId: "todo", editBytes: Data("\"milk\"".utf8))
        try engine.ffiApplyUserEdit(docId: "d", blockId: "todo", editBytes: Data("\"eggs\"".utf8))
        let bytes = try engine.ffiGetBlockContent(docId: "d", blockId: "todo")
        let items = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [Any])
        XCTAssertEqual(items.count, 2)
        let rendered = String(decoding: bytes, as: UTF8.self)
        XCTAssertTrue(rendered.contains("milk") && rendered.contains("eggs"), rendered)
    }

    func testOpenDocumentWithContentReturnsAllBlocks() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        try engine.ffiCreateBlock(docId: "d", blockId: "a", kind: "text")
        try engine.ffiCreateBlock(docId: "d", blockId: "b", kind: "text")
        try engine.ffiApplyUserEdit(docId: "d", blockId: "a", editBytes: Data("first".utf8))
        try engine.ffiApplyUserEdit(docId: "d", blockId: "b", editBytes: Data("second".utf8))

        let view = try engine.ffiOpenDocumentWithContent(docId: "d")
        XCTAssertEqual(view.kind, "note")
        let byId = Dictionary(uniqueKeysWithValues: view.blocks.map { ($0.blockId, $0) })
        XCTAssertEqual(byId["a"]?.kind, "text")
        XCTAssertEqual(byId["a"].map { String(decoding: $0.renderBytes, as: UTF8.self) }, "first")
        XCTAssertEqual(byId["b"].map { String(decoding: $0.renderBytes, as: UTF8.self) }, "second")
    }

    func testTelemetrySnapshotIsJson() throws {
        let engine = try memoryEngine()
        let json = try engine.ffiGetTelemetrySnapshot()
        XCTAssertNoThrow(try JSONSerialization.jsonObject(with: Data(json.utf8)))
    }
}

// MARK: - Sync between two in-process nodes over loopback QUIC

final class SyncTests: XCTestCase {
    private var engines: [TacitEngine] = []

    override func tearDown() {
        for engine in engines {
            try? engine.ffiStopNetwork()
        }
        engines = []
        super.tearDown()
    }

    private func node() throws -> TacitEngine {
        let engine = try memoryEngine()
        engines.append(engine)
        return engine
    }

    /// Mutual trust, i.e. what a completed QR + SAS pairing leaves behind.
    private func pair(_ a: TacitEngine, _ b: TacitEngine) throws {
        let pubA = hex(try XCTUnwrap(a.ffiGetDevicePublicInfo()).verifyingKey)
        let pubB = hex(try XCTUnwrap(b.ffiGetDevicePublicInfo()).verifyingKey)
        XCTAssertEqual(try a.ffiAddTrustedDevice(ed25519PubkeyHex: pubB), b.ffiPeerId())
        XCTAssertEqual(try b.ffiAddTrustedDevice(ed25519PubkeyHex: pubA), a.ffiPeerId())
    }

    private func connected(_ a: TacitEngine, _ b: TacitEngine) throws -> Bool {
        guard let sa = try a.ffiNetworkStatus(), let sb = try b.ffiNetworkStatus() else {
            return false
        }
        return sa.connectedPeers.contains(b.ffiPeerId()) && sb.connectedPeers.contains(a.ffiPeerId())
    }

    /// Two paired nodes with networks started on loopback and A dialling B.
    private func connectedPair() throws -> (TacitEngine, TacitEngine) {
        let a = try node()
        let b = try node()
        try pair(a, b)
        _ = try a.ffiStartNetwork(config: networkConfig())
        let addrB = try b.ffiStartNetwork(config: networkConfig())
        XCTAssertTrue(addrB.hasPrefix("127.0.0.1:"), addrB)
        XCTAssertFalse(addrB.hasSuffix(":0"), "actual port is returned: \(addrB)")
        try a.ffiConnectPeer(peerId: b.ffiPeerId(), addr: addrB)
        try waitUntil("both nodes report an authenticated connection") { try connected(a, b) }
        return (a, b)
    }

    func testPairingRecordsTrustedDevices() throws {
        let a = try node()
        let b = try node()
        try pair(a, b)
        XCTAssertEqual(try a.ffiTrustedDevices(), [b.ffiPeerId()])
        XCTAssertEqual(try b.ffiTrustedDevices(), [a.ffiPeerId()])
    }

    func testTwoNodesSyncTextBothWays() throws {
        let (a, b) = try connectedPair()

        try a.ffiCreateDocument(docId: "notes", kind: "note")
        try a.ffiCreateBlock(docId: "notes", blockId: "intro", kind: "text")
        try a.ffiApplyUserEdit(docId: "notes", blockId: "intro", editBytes: Data("hello".utf8))
        try waitUntil("B receives A's document") { text(b, "notes", "intro") == "hello" }
        XCTAssertEqual(try b.ffiOpenDocument(docId: "notes").kind, "note")

        try b.ffiApplyUserEdit(docId: "notes", blockId: "intro", editBytes: Data(" world".utf8))
        try waitUntil("A receives B's edit") { text(a, "notes", "intro") == "hello world" }

        let status = try XCTUnwrap(try a.ffiNetworkStatus())
        XCTAssertTrue(status.connectedPeers.contains(b.ffiPeerId()))
        XCTAssertFalse(status.relayConnected)
    }

    func testConcurrentTodoEditsConverge() throws {
        let (a, b) = try connectedPair()
        try a.ffiCreateDocument(docId: "d", kind: "note")
        try a.ffiCreateBlock(docId: "d", blockId: "todo", kind: "todo")
        try waitUntil("B sees the block") { text(b, "d", "todo") != nil }

        let group = DispatchGroup()
        let failures = RecordingListener()  // collects error descriptions from both writers
        for (engine, prefix) in [(a, "a"), (b, "b")] {
            group.enter()
            DispatchQueue.global().async {
                defer { group.leave() }
                do {
                    for i in 0..<10 {
                        try engine.ffiApplyUserEdit(
                            docId: "d", blockId: "todo", editBytes: Data("\"\(prefix)\(i)\"".utf8))
                    }
                } catch {
                    failures.onEvent(eventJson: "\(prefix): \(error)")
                }
            }
        }
        group.wait()
        XCTAssertEqual(failures.events, [])

        func items(_ engine: TacitEngine) -> [String]? {
            guard let bytes = try? engine.ffiGetBlockContent(docId: "d", blockId: "todo") else {
                return nil
            }
            return (try? JSONSerialization.jsonObject(with: bytes) as? [Any])?.map { "\($0)" }
        }
        try waitUntil("both nodes hold the same 20 items") {
            guard let x = items(a), let y = items(b) else { return false }
            return x == y && x.count == 20
        }
        let all = Set(items(a) ?? [])
        for i in 0..<10 {
            XCTAssertTrue(all.contains("a\(i)"), "missing a\(i)")
            XCTAssertTrue(all.contains("b\(i)"), "missing b\(i)")
        }
    }

    func testUnpairedNodeDoesNotConnectOrReceiveData() throws {
        let a = try node()
        let stranger = try node()
        // Only A trusts the stranger; the stranger does not trust A.
        let pubStranger = hex(try XCTUnwrap(stranger.ffiGetDevicePublicInfo()).verifyingKey)
        _ = try a.ffiAddTrustedDevice(ed25519PubkeyHex: pubStranger)
        _ = try a.ffiStartNetwork(config: networkConfig())
        let addr = try stranger.ffiStartNetwork(config: networkConfig())
        try a.ffiCreateDocument(docId: "secret", kind: "note")
        try a.ffiCreateBlock(docId: "secret", blockId: "b", kind: "text")
        try a.ffiApplyUserEdit(docId: "secret", blockId: "b", editBytes: Data("private".utf8))
        try a.ffiConnectPeer(peerId: stranger.ffiPeerId(), addr: addr)

        Thread.sleep(forTimeInterval: 3)
        XCTAssertFalse(try connected(a, stranger))
        XCTAssertNil(text(stranger, "secret", "b"))
        assertTacitError(try stranger.ffiOpenDocument(docId: "secret")) { _ in true }
    }

    func testStopNetworkClearsStatus() throws {
        let engine = try node()
        _ = try engine.ffiStartNetwork(config: networkConfig())
        XCTAssertNotNil(try engine.ffiNetworkStatus())
        try engine.ffiStopNetwork()
        XCTAssertNil(try engine.ffiNetworkStatus())
    }
}

// MARK: - Error handling

final class ErrorTests: XCTestCase {
    func testMissingDocumentThrows() throws {
        let engine = try memoryEngine()
        assertTacitError(try engine.ffiOpenDocument(docId: "nope")) { error in
            "\(error)".contains("nope")
        }
        assertTacitError(try engine.ffiCreateBlock(docId: "nope", blockId: "b", kind: "text")) { _ in true }
    }


    func testMissingBlockThrows() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        assertTacitError(try engine.ffiGetBlockContent(docId: "d", blockId: "nope")) { error in
            if case .BlockNotFound(let docId, let blockId) = error {
                return docId == "d" && blockId == "nope"
            }
            return false
        }
        assertTacitError(
            try engine.ffiApplyUserEdit(docId: "d", blockId: "nope", editBytes: Data("x".utf8))
        ) { _ in true }
    }

    func testUnknownBlockKindIsConfigError() throws {
        let engine = try memoryEngine()
        try engine.ffiCreateDocument(docId: "d", kind: "note")
        assertTacitError(try engine.ffiCreateBlock(docId: "d", blockId: "b", kind: "spreadsheet"), isConfig)
    }

    func testEphemeralKeysWithFileDatabaseAreRejected() {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("tacit-\(UUID().uuidString).db").path
        defer { try? FileManager.default.removeItem(atPath: path) }
        assertTacitError(
            try TacitEngine.openWithKeyStorage(storePath: path, keyStorage: .ephemeralInMemory), isConfig)
    }

    func testInvalidTrustedDeviceKeyIsConfigError() throws {
        let engine = try memoryEngine()
        assertTacitError(try engine.ffiAddTrustedDevice(ed25519PubkeyHex: "not hex"), isConfig)
    }

    func testNetworkingWithoutIdentityIsConfigError() throws {
        let engine = try TacitEngine.open(storePath: "", peerId: "1")
        assertTacitError(try engine.ffiStartNetwork(config: networkConfig()), isConfig)
    }

    func testInvalidNetworkConfigIsConfigError() throws {
        let engine = try memoryEngine()
        assertTacitError(try engine.ffiStartNetwork(config: networkConfig(listen: "not an address")), isConfig)
        // The relay needs its address, certificate and secret together.
        assertTacitError(
            try engine.ffiStartNetwork(config: networkConfig(relayAddr: "127.0.0.1:4433")), isConfig)
        XCTAssertNil(try engine.ffiNetworkStatus())
        assertTacitError(try engine.ffiConnectPeer(peerId: "00", addr: "nowhere"), isConfig)
    }

    func testFailingHostSecretStorageSurfacesAsCryptoError() {
        assertTacitError(
            try TacitEngine.openWithSecretStorage(storePath: "", storage: FailingSecretStorage()), isCrypto)
    }

    func testLostDeviceKeyIsReportedOnReopen() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tacit-swift-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("tacit.db").path
        do {
            _ = try TacitEngine.openWithSecretStorage(storePath: path, storage: MemorySecretStorage())
        }
        // A fresh (empty) keychain no longer holds the key the database refers to.
        assertTacitError(
            try TacitEngine.openWithSecretStorage(storePath: path, storage: MemorySecretStorage()), isCrypto)
    }

    func testErrorsHaveDescriptions() {
        let error = TacitFfiError.Config("bad")
        XCTAssertFalse(error.localizedDescription.isEmpty)
        XCTAssertEqual(error, TacitFfiError.Config("bad"))
    }
}
