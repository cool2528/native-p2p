package com.nativep2p;

/** Android wrapper over the NativeP2P C ABI (libnativep2p). */
public final class NativeP2P implements AutoCloseable {
    public interface Listener {
        void onState(String state);
        void onDatagram(byte[] data);
        void onStreamData(int streamId, byte[] data);
        void onStreamEof(int streamId);
        void onPath(String path);
        void onError(String error);
        /** Structured error twin of onError; default forwards to onError. */
        default void onErrorCode(int code, String error) { onError(error); }
        boolean confirmPairing(String sas);
    }

    public static final class Config {
        public String preset = "free-direct-norelay";
        public String signalHost = "127.0.0.1";
        public int signalPort = 39001;
        public boolean signalPlain = true;
        public String room = "";
        public boolean offer = true;
        public String pskHex;
        public String identitySeedHex;
        public String peerIdentityHex;
        public String signalToken;
        public String signalCaFile;
        public String signalServerName;
        public String httpsProxy;
        public String turnHost;
        public int turnPort = 3478;
        public String turnUsername;
        public String turnPassword;
        public String lanTarget;
        public int connectTimeoutSeconds = 30;
    }

    private long handle;
    @SuppressWarnings("unused") private final Listener listener; // kept alive for JNI callbacks

    static {
        System.loadLibrary("nativep2p");
    }

    public NativeP2P(Config config, Listener listener) {
        if (config == null || listener == null) throw new IllegalArgumentException("config/listener required");
        this.listener = listener;
        handle = nativeCreate(config.preset, config.signalHost, config.signalPort, config.signalPlain,
                config.room, config.offer, config.pskHex, config.identitySeedHex, config.peerIdentityHex,
                config.signalToken, config.turnHost, config.turnPort, config.turnUsername,
                config.turnPassword, config.lanTarget, config.connectTimeoutSeconds,
                config.signalCaFile, config.signalServerName, config.httpsProxy, listener);
        if (handle == 0) throw new IllegalStateException("NativeP2P create failed: " + nativeLastError());
    }

    public synchronized void start() {
        if (handle == 0) throw new IllegalStateException("closed");
        if (nativeStart(handle) != 0) throw new IllegalStateException("start failed: " + nativeLastError());
    }

    /** Re-pair the transport on the same rendezvous (fresh ICE credentials). */
    public synchronized void restart() {
        if (handle == 0) throw new IllegalStateException("closed");
        if (nativeRestart(handle) != 0) throw new IllegalStateException("restart failed: " + nativeLastError());
    }

    /** JSON diagnostics snapshot (counters, selected pair, ICE diagnostics). */
    public synchronized String diagnosticsJson() {
        return handle == 0 ? "{}" : nativeDiagnosticsJson(handle);
    }

    public synchronized int sendDatagram(byte[] data) {
        return handle == 0 ? -1 : nativeSendDatagram(handle, data);
    }

    public synchronized int streamWrite(int streamId, byte[] data) {
        return handle == 0 ? -1 : nativeStreamWrite(handle, streamId, data);
    }

    public synchronized int streamClose(int streamId) {
        return handle == 0 ? -1 : nativeStreamClose(handle, streamId);
    }

    public synchronized boolean isConnected() {
        return handle != 0 && nativeIsConnected(handle);
    }

    /** 32-byte Ed25519 identity public key (X25519 preset) or null in PSK mode. */
    public synchronized byte[] identityPublicKey() {
        return handle == 0 ? null : nativeIdentityPublicKey(handle);
    }

    @Override
    public synchronized void close() {
        if (handle != 0) {
            nativeDestroy(handle);
            handle = 0;
        }
    }

    private static native long nativeCreate(String preset, String signalHost, int signalPort,
            boolean signalPlain, String room, boolean offer, String pskHex, String identitySeedHex,
            String peerIdentityHex, String signalToken, String turnHost, int turnPort,
            String turnUsername, String turnPassword, String lanTarget, int timeoutSeconds,
            String signalCaFile, String signalServerName, String httpsProxy, Object listener);
    private static native int nativeStart(long handle);
    private static native int nativeRestart(long handle);
    private static native String nativeDiagnosticsJson(long handle);
    private static native void nativeDestroy(long handle);
    private static native int nativeSendDatagram(long handle, byte[] data);
    private static native int nativeStreamWrite(long handle, int streamId, byte[] data);
    private static native int nativeStreamClose(long handle, int streamId);
    private static native boolean nativeIsConnected(long handle);
    private static native byte[] nativeIdentityPublicKey(long handle);
    private static native String nativeLastError();
}
