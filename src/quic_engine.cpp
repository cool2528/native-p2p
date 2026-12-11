#include "p2p/quic_engine.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>

namespace p2p {
namespace {

constexpr std::uint8_t kAlpnWire[] = {7, 'n', 'p', '2', 'p', '-', 'q', '1'};
constexpr std::size_t kMaxPacketSize = 1452;

int alpn_select_cb(SSL *, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *) {
    if (SSL_select_next_proto(const_cast<unsigned char **>(out), outlen, kAlpnWire,
                              static_cast<unsigned int>(sizeof(kAlpnWire)), in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

void put_u32_at(std::uint8_t *out, std::uint32_t value) {
    out[0] = static_cast<std::uint8_t>(value >> 24);
    out[1] = static_cast<std::uint8_t>(value >> 16);
    out[2] = static_cast<std::uint8_t>(value >> 8);
    out[3] = static_cast<std::uint8_t>(value);
}
std::uint32_t get_u32_at(const std::uint8_t *in) {
    return (std::uint32_t(in[0]) << 24) | (std::uint32_t(in[1]) << 16) |
           (std::uint32_t(in[2]) << 8) | in[3];
}

std::array<std::uint8_t, 32> sha256_of(const std::uint8_t *data, std::size_t len) {
    std::array<std::uint8_t, 32> out{};
    unsigned int size = 0;
    if (EVP_Digest(data, len, out.data(), &size, EVP_sha256(), nullptr) != 1 || size != out.size())
        throw std::runtime_error("SHA-256 failed");
    return out;
}

std::array<std::uint8_t, 32> spki_fingerprint(EVP_PKEY *key) {
    const int len = i2d_PUBKEY(key, nullptr);
    if (len <= 0)
        throw std::runtime_error("SPKI encoding failed");
    Bytes der(static_cast<std::size_t>(len));
    std::uint8_t *p = der.data();
    if (i2d_PUBKEY(key, &p) != len)
        throw std::runtime_error("SPKI encoding failed");
    return sha256_of(der.data(), der.size());
}

int expected_fp_ex_index() {
    static int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

int verify_fingerprint_cb(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)preverify_ok; // pinning decides, chain trust does not
    // Pin strictly against the peer leaf certificate (depth 0).
    if (X509_STORE_CTX_get_error_depth(ctx) != 0)
        return 0;
    X509 *cert = X509_STORE_CTX_get_current_cert(ctx);
    if (!cert)
        return 0;
    // The special index yields the SSL* performing this handshake; our pinned
    // fingerprint lives in a custom SSL ex_data slot set in setup_tls.
    SSL *ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    const auto *expected = ssl ? static_cast<const std::array<std::uint8_t, 32> *>(
                                     SSL_get_ex_data(ssl, expected_fp_ex_index()))
                               : nullptr;
    if (!expected || std::all_of(expected->begin(), expected->end(), [](std::uint8_t b) { return b == 0; }))
        return 0;
    EVP_PKEY *key = X509_get_pubkey(cert);
    if (!key)
        return 0;
    bool match = false;
    try {
        match = CRYPTO_memcmp(spki_fingerprint(key).data(), expected->data(), 32) == 0;
    } catch (...) {
        match = false;
    }
    EVP_PKEY_free(key);
    return match ? 1 : 0;
}

void rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx *) {
    (void)RAND_bytes(dest, static_cast<int>(destlen));
}
int get_new_cid_cb(ngtcp2_conn *, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen, void *) {
    cid->datalen = cidlen;
    if (RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}
// (get_conn callback is a static member of Impl below)

} // namespace

struct QuicEngine::Impl {
    // NOTE: probe array is declared before conn so it outlives it (settings
    // copy only the pointer).
    std::array<std::uint16_t, 3> pmtud_probes{1240, 1352, 1452}; // all > NGTCP2_MAX_UDP_PAYLOAD_SIZE (1200)
    QuicRole role;
    std::array<std::uint8_t, 32> expected_fp{};
    std::array<std::uint8_t, 32> local_fp{};
    SdkConfig tuning;
    QuicCallbacks cb;

    ngtcp2_conn *conn = nullptr;
    ngtcp2_crypto_ossl_ctx *cctx = nullptr;
    SSL_CTX *ssl_ctx = nullptr;
    SSL *ssl = nullptr;
    EVP_PKEY *pkey = nullptr;
    X509 *cert = nullptr;
    ngtcp2_crypto_conn_ref conn_ref{};
    bool connected_flag = false;
    bool failed = false;
    bool started = false;

    struct Segment {
        Bytes wire;
        std::size_t app_payload_len = 0;
        std::uint64_t start_offset = 0;
    };
    struct SendState {
        int64_t quic_id = -1;
        std::deque<Segment> writing;  // not yet fully handed to ngtcp2
        std::deque<Segment> inflight; // handed off, awaiting ACK (must stay intact)
        std::size_t write_offset_in_head = 0;
        std::uint64_t next_offset = 0; // wire offset assigned to next segment
        std::uint64_t acked_offset = 0;
        bool fin_requested = false;
        bool fin_sent = false;
        bool head_blocked = false;
    };
    struct RecvState {
        bool header_done = false;
        std::uint32_t app_id = 0;
        std::array<std::uint8_t, 8> prefix{};
        std::size_t prefix_len = 0;
        bool eof_delivered = false;
    };
    std::map<std::uint32_t, SendState> senders;        // by app stream id
    std::map<int64_t, std::uint32_t> send_app_by_quic; // quic id -> app id (send side only)
    std::map<int64_t, RecvState> receivers;            // by quic stream id
    std::uint32_t rr_cursor = 0;                       // round-robin cursor for app streams > 0

    static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
        return static_cast<Impl *>(ref->user_data)->conn;
    }

    explicit Impl(QuicRole r, std::array<std::uint8_t, 32> expected, const SdkConfig &tuning_cfg,
                  QuicCallbacks callbacks)
        : role(r), expected_fp(expected), tuning(tuning_cfg), cb(std::move(callbacks)) {
        static std::once_flag init_once;
        std::call_once(init_once, [] { (void)ngtcp2_crypto_ossl_init(); });
        conn_ref.get_conn = &Impl::get_conn;
        conn_ref.user_data = this;
        make_identity();
        make_ssl_ctx();
        if (ngtcp2_crypto_ossl_ctx_new(&cctx, nullptr) != 0)
            throw std::runtime_error("QUIC crypto context creation failed");
    }
    ~Impl() {
        if (conn)
            ngtcp2_conn_del(conn);
        if (cctx)
            ngtcp2_crypto_ossl_ctx_del(cctx);
        if (ssl) {
            SSL_set_app_data(ssl, nullptr);
            SSL_free(ssl);
        }
        if (ssl_ctx)
            SSL_CTX_free(ssl_ctx);
        if (cert)
            X509_free(cert);
        if (pkey)
            EVP_PKEY_free(pkey);
    }

    void fail(const std::string &message) {
        if (failed)
            return;
        failed = true;
        if (cb.on_error)
            cb.on_error(message);
    }

    void make_identity() {
        pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
        if (!pkey)
            throw std::runtime_error("Ed25519 key generation failed");
        cert = X509_new();
        if (!cert)
            throw std::runtime_error("Certificate allocation failed");
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert), 366 * 86400);
        X509_set_pubkey(cert, pkey);
        X509_NAME *name = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char *>("NativeP2P QUIC"), -1, -1, 0);
        X509_set_issuer_name(cert, name);
        if (X509_sign(cert, pkey, nullptr) == 0)
            throw std::runtime_error("Self-signed certificate creation failed");
        local_fp = spki_fingerprint(pkey);
    }

    void make_ssl_ctx() {
        ssl_ctx = SSL_CTX_new(role == QuicRole::Client ? TLS_client_method() : TLS_server_method());
        if (!ssl_ctx)
            throw std::runtime_error("SSL_CTX creation failed");
        if (SSL_CTX_use_certificate(ssl_ctx, cert) != 1 ||
            SSL_CTX_use_PrivateKey(ssl_ctx, pkey) != 1 ||
            SSL_CTX_check_private_key(ssl_ctx) != 1)
            throw std::runtime_error("Loading ephemeral QUIC certificate failed");
        SSL_CTX_set_verify(ssl_ctx,
                           SSL_VERIFY_PEER | (role == QuicRole::Server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0),
                           verify_fingerprint_cb);
        if (role == QuicRole::Server) {
            SSL_CTX_set_alpn_select_cb(ssl_ctx, &alpn_select_cb, nullptr);
        } else {
            SSL_CTX_set_alpn_protos(ssl_ctx, kAlpnWire, static_cast<unsigned int>(sizeof(kAlpnWire)));
        }
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    }

    // ngtcp2_addr.addr is a pointer into caller-owned storage; wire it to
    // the storage's own addrbufs (rebound here because the storage object
    // itself lives at the call site).
    void init_dummy_path(ngtcp2_path_storage &ps) {
        ngtcp2_path_storage_zero(&ps);
        auto *local = reinterpret_cast<sockaddr_in *>(&ps.local_addrbuf);
        local->sin_family = AF_INET;
        local->sin_port = htons(39001);
        local->sin_addr.s_addr = htonl(0x7f000001);
        auto *remote = reinterpret_cast<sockaddr_in *>(&ps.remote_addrbuf);
        remote->sin_family = AF_INET;
        remote->sin_port = htons(39002);
        remote->sin_addr.s_addr = htonl(0x7f000001);
        ps.path.local.addr = reinterpret_cast<ngtcp2_sockaddr *>(&ps.local_addrbuf);
        ps.path.local.addrlen = sizeof(sockaddr_in);
        ps.path.remote.addr = reinterpret_cast<ngtcp2_sockaddr *>(&ps.remote_addrbuf);
        ps.path.remote.addrlen = sizeof(sockaddr_in);
        ps.path.user_data = this;
    }

    void configure_callbacks(ngtcp2_callbacks &callbacks) {
        std::memset(&callbacks, 0, sizeof(callbacks));
        callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
        callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        callbacks.handshake_completed = &Impl::on_handshake_completed;
        callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
        callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
        callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
        callbacks.recv_stream_data = &Impl::on_recv_stream_data;
        callbacks.acked_stream_data_offset = &Impl::on_acked_stream_data;
        callbacks.stream_close = &Impl::on_stream_close;
        callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
        callbacks.rand = &rand_cb;
        callbacks.get_new_connection_id = &get_new_cid_cb;
        callbacks.update_key = ngtcp2_crypto_update_key_cb;
        callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
        callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    }

    void configure_settings(ngtcp2_settings &settings, ngtcp2_transport_params &params) {
        ngtcp2_settings_default(&settings);
        settings.cc_algo = tuning.quic_cc_algo == QuicCcAlgo::Cubic ? NGTCP2_CC_ALGO_CUBIC
                             : tuning.quic_cc_algo == QuicCcAlgo::Reno ? NGTCP2_CC_ALGO_RENO
                                                                        : NGTCP2_CC_ALGO_BBR;
        settings.max_tx_udp_payload_size = kMaxPacketSize;
        settings.pmtud_probes = pmtud_probes.data();
        settings.pmtud_probeslen = pmtud_probes.size();
        settings.max_window = tuning.quic_max_conn_window_bytes;
        settings.max_stream_window = tuning.quic_max_stream_window_bytes;
        settings.handshake_timeout = 10 * NGTCP2_SECONDS;
        ngtcp2_transport_params_default(&params);
        params.initial_max_data = tuning.quic_max_conn_window_bytes;
        params.initial_max_stream_data_uni = tuning.quic_max_stream_window_bytes;
        params.initial_max_stream_data_bidi_local = 0;
        params.initial_max_stream_data_bidi_remote = 0;
        params.initial_max_streams_bidi = 0;
        params.initial_max_streams_uni = 100000;
        params.max_idle_timeout = 0; // ICE consent provides liveness
        params.active_connection_id_limit = 2;
        params.max_udp_payload_size = kMaxPacketSize;
    }

    bool setup_tls(bool client) {
        ssl = SSL_new(ssl_ctx);
        if (!ssl)
            return false;
        ngtcp2_crypto_ossl_ctx_set_ssl(cctx, ssl);
        const int rc = client ? ngtcp2_crypto_ossl_configure_client_session(ssl)
                              : ngtcp2_crypto_ossl_configure_server_session(ssl);
        if (rc != 0)
            return false;
        SSL_set_app_data(ssl, &conn_ref);
        SSL_set_ex_data(ssl, expected_fp_ex_index(), &expected_fp);
        if (client) {
            SSL_set_connect_state(ssl);
            SSL_set_tlsext_host_name(ssl, "localhost");
            SSL_set_alpn_protos(ssl, kAlpnWire, static_cast<unsigned int>(sizeof(kAlpnWire)));
        } else {
            SSL_set_accept_state(ssl);
        }
        return true;
    }

    void create_client_conn(std::uint64_t now_ns) {
        ngtcp2_cid dcid{};
        dcid.datalen = 16;
        if (RAND_bytes(dcid.data, static_cast<int>(dcid.datalen)) != 1)
            throw std::runtime_error("QUIC DCID generation failed");
        ngtcp2_cid scid{};
        scid.datalen = 8;
        if (RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1)
            throw std::runtime_error("QUIC SCID generation failed");
        ngtcp2_path_storage path_storage;
        init_dummy_path(path_storage);
        ngtcp2_path *path = &path_storage.path;
        ngtcp2_callbacks callbacks;
        configure_callbacks(callbacks);
        ngtcp2_settings settings;
        ngtcp2_transport_params params;
        configure_settings(settings, params);
        settings.initial_ts = now_ns;
        const int rc = ngtcp2_conn_client_new(&conn, &dcid, &scid, path, NGTCP2_PROTO_VER_V1,
                                              &callbacks, &settings, &params, nullptr, this);
        if (rc != 0)
            throw std::runtime_error(std::string("ngtcp2_conn_client_new failed: ") +
                                     ngtcp2_strerror(rc));
        if (!setup_tls(true))
            throw std::runtime_error("QUIC client TLS setup failed");
        ngtcp2_conn_set_tls_native_handle(conn, cctx);
    }

    void create_server_conn(const ngtcp2_cid &client_scid, const ngtcp2_cid &client_dcid,
                            std::uint32_t version, std::uint64_t now_ns) {
        ngtcp2_cid scid{};
        scid.datalen = 8;
        if (RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1)
            throw std::runtime_error("QUIC SCID generation failed");
        ngtcp2_path_storage path_storage;
        init_dummy_path(path_storage);
        ngtcp2_path *path = &path_storage.path;
        ngtcp2_callbacks callbacks;
        configure_callbacks(callbacks);
        ngtcp2_settings settings;
        ngtcp2_transport_params params;
        configure_settings(settings, params);
        params.original_dcid = client_dcid;
        params.original_dcid_present = 1;
        settings.initial_ts = now_ns;
        const int rc = ngtcp2_conn_server_new(&conn, &client_scid, &scid, path, version, &callbacks,
                                              &settings, &params, nullptr, this);
        if (rc != 0)
            throw std::runtime_error(std::string("ngtcp2_conn_server_new failed: ") +
                                     ngtcp2_strerror(rc));
        if (!setup_tls(false))
            throw std::runtime_error("QUIC server TLS setup failed");
        ngtcp2_conn_set_tls_native_handle(conn, cctx);
    }

    static Impl *from_user(void *user_data) { return static_cast<Impl *>(user_data); }

    static int on_handshake_completed(ngtcp2_conn *, void *user_data) {
        Impl *impl = from_user(user_data);
        impl->connected_flag = true;
        if (impl->cb.on_connected)
            impl->cb.on_connected();
        return 0;
    }

    static int on_recv_stream_data(ngtcp2_conn *conn, std::uint32_t flags, int64_t stream_id,
                                   std::uint64_t offset, const std::uint8_t *data, std::size_t datalen,
                                   void *user_data, void *) {
        (void)offset; // app-stream reassembly is driven by the wire prefix, not offsets
        Impl *impl = from_user(user_data);
        RecvState &recv = impl->receivers[stream_id];
        std::size_t off = 0;
        if (!recv.header_done) {
            while (recv.prefix_len < 8 && off < datalen)
                recv.prefix[recv.prefix_len++] = data[off++];
            if (recv.prefix_len < 8) {
                // Header split across packets; still advance flow-control
                // windows for the consumed bytes.
                ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
                ngtcp2_conn_extend_max_offset(conn, datalen);
                return 0;
            }
            recv.app_id = get_u32_at(recv.prefix.data());
            recv.header_done = true;
        }
        if (datalen > off && impl->cb.on_stream_data) {
            impl->cb.on_stream_data(recv.app_id, Bytes(data + off, data + datalen));
        }
        const bool fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        if (fin && recv.header_done && !recv.eof_delivered) {
            recv.eof_delivered = true;
            if (impl->cb.on_stream_eof)
                impl->cb.on_stream_eof(recv.app_id);
        }
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
        return 0;
    }

    static int on_acked_stream_data(ngtcp2_conn *, int64_t stream_id, std::uint64_t offset,
                                    std::uint64_t datalen, void *user_data, void *) {
        Impl *impl = from_user(user_data);
        auto map_it = impl->send_app_by_quic.find(stream_id);
        if (map_it == impl->send_app_by_quic.end())
            return 0;
        const std::uint32_t app_id = map_it->second;
        auto send_it = impl->senders.find(app_id);
        if (send_it == impl->senders.end())
            return 0;
        SendState &send = send_it->second;
        const std::uint64_t acked_end = offset + datalen;
        send.acked_offset = std::max(send.acked_offset, acked_end);
        while (!send.inflight.empty()) {
            Segment &head = send.inflight.front();
            if (head.start_offset + head.wire.size() > send.acked_offset)
                break;
            const std::size_t payload = head.app_payload_len;
            send.inflight.pop_front();
            if (impl->cb.on_stream_acked)
                impl->cb.on_stream_acked(app_id, payload);
        }
        if (send.fin_sent && send.writing.empty() && send.inflight.empty()) {
            impl->send_app_by_quic.erase(map_it);
            impl->senders.erase(send_it);
        }
        return 0;
    }

    static int on_stream_close(ngtcp2_conn *conn, std::uint32_t, int64_t stream_id, std::uint64_t,
                               void *user_data, void *) {
        Impl *impl = from_user(user_data);
        auto it = impl->receivers.find(stream_id);
        if (it != impl->receivers.end()) {
            const bool deliver_eof = it->second.header_done && !it->second.eof_delivered;
            const std::uint32_t app_id = it->second.app_id;
            impl->receivers.erase(it);
            if (deliver_eof && impl->cb.on_stream_eof)
                impl->cb.on_stream_eof(app_id);
        }
        // Always replenish credit for any peer-initiated unidirectional stream
        // (even if reset before any data arrived) to prevent stream-ID exhaustion.
        if (!ngtcp2_conn_is_local_stream(conn, stream_id) && !ngtcp2_is_bidi_stream(stream_id))
            ngtcp2_conn_extend_max_streams_uni(conn, 1);
        auto map_it = impl->send_app_by_quic.find(stream_id);
        if (map_it != impl->send_app_by_quic.end()) {
            const std::uint32_t app_id = map_it->second;
            impl->send_app_by_quic.erase(map_it);
            auto send_it = impl->senders.find(app_id);
            if (send_it != impl->senders.end()) {
                // Release backpressure for any unacked/unsent payload bytes if
                // the stream was reset/closed prematurely (ngtcp2 will not fire
                // acked_stream_data_offset after stream_close).
                std::size_t unreleased = 0;
                for (const auto &seg : send_it->second.inflight)
                    unreleased += seg.app_payload_len;
                for (const auto &seg : send_it->second.writing)
                    unreleased += seg.app_payload_len;
                impl->senders.erase(send_it);
                if (unreleased > 0 && impl->cb.on_stream_acked)
                    impl->cb.on_stream_acked(app_id, unreleased);
            }
        }
        return 0;
    }

    void sync_connected() {
        if (!connected_flag && conn && ngtcp2_conn_get_handshake_completed(conn)) {
            connected_flag = true;
            if (cb.on_connected)
                cb.on_connected();
        }
    }
};

QuicEngine::QuicEngine(QuicRole role, std::array<std::uint8_t, 32> expected_peer_fingerprint,
                       const SdkConfig &tuning, QuicCallbacks callbacks)
    : impl_(std::make_unique<Impl>(role, expected_peer_fingerprint, tuning, std::move(callbacks))) {}

QuicEngine::~QuicEngine() = default;

std::array<std::uint8_t, 32> QuicEngine::local_fingerprint() const { return impl_->local_fp; }

void QuicEngine::set_expected_peer_fingerprint(const std::array<std::uint8_t, 32> &fingerprint) {
    impl_->expected_fp = fingerprint;
}

void QuicEngine::start_handshake(std::uint64_t now_ns) {
    if (impl_->conn || impl_->role != QuicRole::Client)
        return;
    impl_->started = true;
    try {
        impl_->create_client_conn(now_ns);
    } catch (const std::exception &e) {
        impl_->fail(e.what());
        return;
    }
    pump(now_ns);
}

bool QuicEngine::on_packet(const Bytes &packet, std::uint64_t now_ns) {
    Impl &impl = *impl_;
    if (impl.failed)
        return false;
    if (!impl.conn) {
        if (impl.role == QuicRole::Client)
            return true; // stray packet before handshake start: drop
        ngtcp2_pkt_hd hd{};
        const ngtcp2_ssize decoded = ngtcp2_pkt_decode_hd_long(&hd, packet.data(), packet.size());
        if (decoded <= 0 || hd.version != NGTCP2_PROTO_VER_V1 || hd.type != NGTCP2_PKT_INITIAL)
            return true; // not a usable Initial: drop silently
        try {
            impl.create_server_conn(hd.scid, hd.dcid, hd.version, now_ns);
            impl.started = true;
        } catch (const std::exception &e) {
            impl.fail(e.what());
            return false;
        }
    }
    ngtcp2_path_storage path_storage;
    impl.init_dummy_path(path_storage);
    const int rc = ngtcp2_conn_read_pkt(impl.conn, &path_storage.path, nullptr, packet.data(),
                                       packet.size(), now_ns);
    if (rc != 0) {
        if (rc == NGTCP2_ERR_DROP_CONN || rc == NGTCP2_ERR_CRYPTO) {
            impl.fail(std::string("QUIC read failed: ") + ngtcp2_strerror(rc));
            return false;
        }
        // RETRY/DRAINING/etc: let the pump produce any response packet.
    }
    impl.sync_connected();
    return !impl.failed;
}

bool QuicEngine::stream_write(std::uint32_t app_stream_id, const Bytes &data) {
    Impl &impl = *impl_;
    if (impl.failed)
        return false;
    if (data.empty())
        return true;
    Impl::SendState &send = impl.senders[app_stream_id];
    if (send.fin_requested)
        return false; // stream already closed for writing
    Bytes wire;
    std::size_t payload_len = data.size();
    if (send.next_offset == 0) {
        // First segment on this app stream carries the routing header.
        wire.resize(8);
        put_u32_at(wire.data(), app_stream_id);
        put_u32_at(wire.data() + 4, 0);
        wire.insert(wire.end(), data.begin(), data.end());
    } else {
        wire = data;
    }
    Impl::Segment segment;
    segment.start_offset = send.next_offset;
    segment.app_payload_len = payload_len;
    segment.wire = std::move(wire);
    send.next_offset += segment.wire.size();
    send.writing.push_back(std::move(segment));
    return true;
}

bool QuicEngine::stream_close(std::uint32_t app_stream_id) {
    Impl &impl = *impl_;
    if (impl.failed)
        return false;
    Impl::SendState &send = impl.senders[app_stream_id];
    if (send.next_offset == 0) {
        // Header-only segment so the receiver can learn the app id.
        Impl::Segment segment;
        segment.wire.resize(8);
        put_u32_at(segment.wire.data(), app_stream_id);
        segment.start_offset = 0;
        segment.app_payload_len = 0;
        send.next_offset = 8;
        send.writing.push_back(std::move(segment));
    }
    send.fin_requested = true;
    return true;
}

void QuicEngine::pump(std::uint64_t now_ns) {
    Impl &impl = *impl_;
    if (!impl.conn || impl.failed)
        return;
    if (now_ns >= ngtcp2_conn_get_expiry(impl.conn)) {
        const int rc = ngtcp2_conn_handle_expiry(impl.conn, now_ns);
        if (rc < 0) {
            impl.fail(std::string("QUIC expiry handling failed: ") + ngtcp2_strerror(rc));
            return;
        }
    }
    for (auto &[app_id, send] : impl.senders)
        send.head_blocked = false;
    std::array<std::uint8_t, 1600> buffer{};
    // Pacing semantics: ngtcp2_conn_update_pkt_tx_time() arms the pacing
    // timer for the *next* packet, so it must be called once per batch, not
    // per packet — updating after every packet throttles the sender to one
    // packet per pacing interval. Emit up to one send quantum of packets,
    // then update the tx time a single time.
    const std::size_t send_quantum = ngtcp2_conn_get_send_quantum(impl.conn);
    std::size_t batch_bytes = 0;
    bool emitted_any = false;
    for (int iter = 0; iter < 10000; ++iter) {
        Impl::SendState *picked = nullptr;
        std::uint32_t picked_app = 0;
        auto is_runnable = [](const Impl::SendState &s) {
            return !s.head_blocked && (!s.writing.empty() || (s.fin_requested && !s.fin_sent));
        };
        // Prioritize stream 0 (control stream) so CANCEL/DONE/NACK are never
        // starved behind bulk data streams; round-robin all other streams.
        if (auto it0 = impl.senders.find(0); it0 != impl.senders.end() && is_runnable(it0->second)) {
            picked = &it0->second;
            picked_app = 0;
        } else if (!impl.senders.empty()) {
            auto start = impl.senders.upper_bound(impl.rr_cursor);
            for (auto it = start; it != impl.senders.end(); ++it) {
                if (it->first != 0 && is_runnable(it->second)) {
                    picked = &it->second;
                    picked_app = it->first;
                    break;
                }
            }
            if (!picked) {
                for (auto it = impl.senders.begin(); it != start; ++it) {
                    if (it->first != 0 && is_runnable(it->second)) {
                        picked = &it->second;
                        picked_app = it->first;
                        break;
                    }
                }
            }
            if (picked)
                impl.rr_cursor = picked_app;
        }
        ngtcp2_ssize pdatalen = -1;
        ngtcp2_ssize nwrite = 0;
        bool emitted = false;
        if (!picked) {
            nwrite = ngtcp2_conn_write_stream(impl.conn, nullptr, nullptr, buffer.data(), buffer.size(),
                                              &pdatalen, 0, -1, nullptr, 0, now_ns);
        } else {
            if (picked->quic_id < 0) {
                int64_t sid = -1;
                const int rc = ngtcp2_conn_open_uni_stream(impl.conn, &sid, nullptr);
                if (rc != 0) {
                    if (rc == NGTCP2_ERR_STREAM_ID_BLOCKED) {
                        picked->head_blocked = true;
                        continue; // allow already-open streams and ACKs to proceed
                    }
                    impl.fail(std::string("ngtcp2_conn_open_uni_stream failed: ") + ngtcp2_strerror(rc));
                    goto pump_done;
                }
                picked->quic_id = sid;
                impl.send_app_by_quic[sid] = picked_app;
            }
            const std::uint8_t *data_ptr = nullptr;
            std::size_t data_len = 0;
            std::uint32_t flags = 0;
            if (!picked->writing.empty()) {
                const Bytes &head = picked->writing.front().wire;
                data_ptr = head.data() + picked->write_offset_in_head;
                data_len = head.size() - picked->write_offset_in_head;
            } else {
                flags = NGTCP2_WRITE_STREAM_FLAG_FIN; // empty FIN frame
            }
            nwrite = ngtcp2_conn_write_stream(impl.conn, nullptr, nullptr, buffer.data(), buffer.size(),
                                              &pdatalen, flags, picked->quic_id, data_ptr, data_len, now_ns);
            if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                picked->head_blocked = true;
                continue;
            }
            if (nwrite >= 0) {
                if (pdatalen > 0 && !picked->writing.empty()) {
                    picked->write_offset_in_head += static_cast<std::size_t>(pdatalen);
                    if (picked->write_offset_in_head >= picked->writing.front().wire.size()) {
                        picked->inflight.push_back(std::move(picked->writing.front()));
                        picked->writing.pop_front();
                        picked->write_offset_in_head = 0;
                    }
                }
                if ((flags & NGTCP2_WRITE_STREAM_FLAG_FIN) && nwrite > 0 && pdatalen == 0)
                    picked->fin_sent = true;
                emitted = nwrite > 0;
            }
        }
        if (nwrite == NGTCP2_ERR_WRITE_MORE)
            continue; // cannot happen without FLAG_MORE; defensive
        if (nwrite < 0) {
            impl.fail(std::string("QUIC write failed: ") + ngtcp2_strerror(static_cast<int>(nwrite)));
            goto pump_done;
        }
        if (nwrite == 0)
            break; // congestion limited / pacing gate closed / nothing to write now
        emitted_any = true;
        batch_bytes += static_cast<std::size_t>(nwrite);
        if (emitted || !picked) {
            if (impl.cb.on_packet)
                impl.cb.on_packet(Bytes(buffer.data(), buffer.data() + nwrite));
        }
        if (batch_bytes >= send_quantum)
            break;
        if (!picked)
            continue; // handshake/ack work may remain
    }
pump_done:
    impl.sync_connected();
    if (emitted_any && !impl.failed)
        ngtcp2_conn_update_pkt_tx_time(impl.conn, now_ns);
}

bool QuicEngine::connected() const { return impl_->connected_flag; }
bool QuicEngine::failed() const { return impl_->failed; }

QuicStats QuicEngine::stats() const {
    QuicStats out;
    out.connected = impl_->connected_flag;
    if (impl_->conn) {
        ngtcp2_conn_info info{};
        ngtcp2_conn_get_conn_info(impl_->conn, &info);
        out.cwnd_bytes = info.cwnd;
        out.bytes_in_flight = info.bytes_in_flight;
        out.bytes_sent = info.bytes_sent;
        out.smoothed_rtt_ms = static_cast<double>(info.smoothed_rtt) / 1e6;
        out.expiry_ns = ngtcp2_conn_get_expiry(impl_->conn);
    }
    return out;
}

} // namespace p2p
