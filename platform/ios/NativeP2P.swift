import Foundation

// Swift wrapper over the NativeP2P C ABI (see include/nativep2p/nativep2p.h).
// Add nativep2p.h as the bridging header (or a module map) and link the core
// static libraries built for the target architecture. Callbacks other than
// confirmPairing are delivered on `callbackQueue` (main by default);
// confirmPairing runs synchronously on the engine thread and must answer fast.

public protocol NativeP2PListener: AnyObject {
    func onState(_ state: String)
    func onDatagram(_ data: Data)
    func onStreamData(streamId: UInt32, data: Data)
    func onStreamEof(streamId: UInt32)
    func onPath(_ path: String)
    func onError(_ error: String)
    func confirmPairing(sas: String) -> Bool
}

public struct NativeP2PConfig {
    public var preset: String? = "free-direct-norelay"
    public var signalHost: String = "127.0.0.1"
    public var signalPort: UInt16 = 39001
    public var signalPlain: Bool = true
    public var room: String = ""
    public var offer: Bool = true
    public var pskHex: String?
    public var identitySeedHex: String?
    public var peerIdentityHex: String?
    public var signalToken: String?
    public var signalCaFile: String?
    public var signalServerName: String?
    public var httpsProxy: String?
    public var turnHost: String?
    public var turnPort: UInt16 = 3478
    public var turnUsername: String?
    public var turnPassword: String?
    public var lanTarget: String?
    public var connectTimeoutSeconds: Int32 = 30
    public init() {}
}

private final class ListenerBox {
    weak var listener: NativeP2PListener?
    let queue: DispatchQueue
    init(listener: NativeP2PListener, queue: DispatchQueue) {
        self.listener = listener
        self.queue = queue
    }
}

private func withOptionalCString<T>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
    guard let value = value else { return body(nil) }
    return value.withCString { body($0) }
}

public final class NativeP2P {
    private var engine: OpaquePointer?
    private let box: ListenerBox

    public init(config: NativeP2PConfig, listener: NativeP2PListener,
                callbackQueue: DispatchQueue = .main) throws {
        let box = ListenerBox(listener: listener, queue: callbackQueue)
        self.box = box
        var cConfig = np2p_config_t()
        cConfig.signal_port = config.signalPort
        cConfig.signal_plain = config.signalPlain ? 1 : 0
        cConfig.offer = config.offer ? 1 : 0
        cConfig.turn_port = config.turnPort
        cConfig.connect_timeout_seconds = config.connectTimeoutSeconds
        cConfig.user = Unmanaged.passRetained(box).toOpaque()
        cConfig.on_state = { user, state in
            guard let user, let state else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            let text = String(cString: state)
            box.queue.async { box.listener?.onState(text) }
        }
        cConfig.on_datagram = { user, data, len in
            guard let user, let data else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            let bytes = Data(bytes: data, count: len)
            box.queue.async { box.listener?.onDatagram(bytes) }
        }
        cConfig.on_stream_data = { user, streamId, data, len in
            guard let user, let data else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            let bytes = Data(bytes: data, count: len)
            box.queue.async { box.listener?.onStreamData(streamId: streamId, data: bytes) }
        }
        cConfig.on_stream_eof = { user, streamId in
            guard let user else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            box.queue.async { box.listener?.onStreamEof(streamId: streamId) }
        }
        cConfig.on_path = { user, path in
            guard let user, let path else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            let text = String(cString: path)
            box.queue.async { box.listener?.onPath(text) }
        }
        // Errors arrive via on_error_code only (code-prefixed), avoiding duplicates.
        cConfig.on_error_code = { user, code, error in
            guard let user, let error else { return }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            let text = String(cString: error)
            box.queue.async { box.listener?.onError("code=\(code): \(text)") }
        }
        cConfig.confirm_pairing = { user, sas in
            guard let user, let sas else { return 0 }
            let box = Unmanaged<ListenerBox>.fromOpaque(user).takeUnretainedValue()
            // Synchronous by contract: never dispatch to a queue here.
            return (box.listener?.confirmPairing(sas: String(cString: sas)) ?? false) ? 1 : 0
        }
        engine = withOptionalCString(config.preset) { preset in
            withOptionalCString(config.signalHost) { host in
                withOptionalCString(config.room) { room in
                    withOptionalCString(config.pskHex) { psk in
                        withOptionalCString(config.identitySeedHex) { seed in
                            withOptionalCString(config.peerIdentityHex) { peer in
                                withOptionalCString(config.signalToken) { token in
                                    withOptionalCString(config.turnHost) { turnHost in
                                        withOptionalCString(config.turnUsername) { turnUser in
                                            withOptionalCString(config.turnPassword) { turnPass in
                                                withOptionalCString(config.lanTarget) { lan in
                                                withOptionalCString(config.signalCaFile) { ca in
                                                withOptionalCString(config.signalServerName) { serverName in
                                                withOptionalCString(config.httpsProxy) { proxy in
                                                    cConfig.preset = preset
                                                    cConfig.signal_host = host
                                                    cConfig.room = room
                                                    cConfig.psk_hex = psk
                                                    cConfig.identity_seed_hex = seed
                                                    cConfig.peer_identity_public_hex = peer
                                                    cConfig.signal_token = token
                                                    cConfig.turn_host = turnHost
                                                    cConfig.turn_username = turnUser
                                                    cConfig.turn_password = turnPass
                                                    cConfig.lan_discovery_target = lan
                                                    cConfig.signal_ca_file = ca
                                                    cConfig.signal_server_name = serverName
                                                    cConfig.https_proxy = proxy
                                                    return np2p_engine_create(&cConfig)
                                                } } } }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if engine == nil {
            Unmanaged.passUnretained(box).release()
            throw NSError(domain: "NativeP2P", code: 1, userInfo: [
                NSLocalizedDescriptionKey: String(cString: np2p_last_error()),
            ])
        }
    }

    deinit {
        if let engine {
            np2p_engine_destroy(engine)
            Unmanaged.passUnretained(box).release()
        }
    }

    public func start() throws {
        guard let engine, np2p_engine_start(engine) == 0 else {
            throw NSError(domain: "NativeP2P", code: 2, userInfo: [
                NSLocalizedDescriptionKey: String(cString: np2p_last_error()),
            ])
        }
    }

    public func stop() {
        if let engine { np2p_engine_stop(engine) }
    }

    /// Re-pair the transport on the same rendezvous (fresh ICE credentials).
    public func restart() throws {
        guard let engine, np2p_engine_restart(engine) == 0 else {
            throw NSError(domain: "NativeP2P", code: 3, userInfo: [
                NSLocalizedDescriptionKey: String(cString: np2p_last_error()),
            ])
        }
    }

    /// JSON diagnostics snapshot (counters, selected pair, ICE diagnostics).
    public var diagnosticsJson: String {
        guard let engine else { return "{}" }
        for _ in 0..<3 {
            let needed = np2p_diagnostics_json(engine, nil, 0)
            guard needed > 0 else { return "{}" }
            var buffer = [CChar](repeating: 0, count: Int(needed) + 1)
            let written = np2p_diagnostics_json(engine, &buffer, buffer.count)
            guard written > 0 else { return "{}" }
            if Int(written) < buffer.count {
                let count = Int(written)
                return String(bytes: buffer[..<count].map { UInt8(bitPattern: $0) }, encoding: .utf8) ?? "{}"
            }
        }
        return "{}"
    }

    @discardableResult
    public func sendDatagram(_ data: Data) -> Bool {
        guard let engine else { return false }
        return data.withUnsafeBytes { raw in
            np2p_send_datagram(engine, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), data.count) == 0
        }
    }

    @discardableResult
    public func streamWrite(streamId: UInt32, data: Data) -> Bool {
        guard let engine else { return false }
        return data.withUnsafeBytes { raw in
            np2p_stream_write(engine, streamId, raw.baseAddress?.assumingMemoryBound(to: UInt8.self), data.count) == 0
        }
    }

    @discardableResult
    public func streamClose(streamId: UInt32) -> Bool {
        guard let engine else { return false }
        return np2p_stream_close(engine, streamId) == 0
    }

    public var isConnected: Bool {
        guard let engine else { return false }
        return np2p_connected(engine) != 0
    }

    /// 32-byte Ed25519 identity public key (X25519 preset) or nil in PSK mode.
    public var identityPublicKey: Data? {
        guard let engine else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        return np2p_identity_public_key(engine, &out) == 1 ? Data(out) : nil
    }
}
