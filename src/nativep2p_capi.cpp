#include "nativep2p/nativep2p.h"
#include "nativep2p/external.h"
#include "nativep2p/transfer.h"

#ifndef NATIVEP2P_CAPI_VERSION
#define NATIVEP2P_CAPI_VERSION "0.4.2"
#endif

#include "p2p/session.hpp"
#include "p2p/transfer.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

namespace {
thread_local std::string last_error;
int fail_with(const std::string &message) {
    last_error = message;
    return -1;
}
std::array<std::uint8_t, 32> parse_hex32(const char *text) {
    const auto key = p2p::key_from_hex(text);
    std::array<std::uint8_t, 32> out{};
    std::copy(key.begin(), key.end(), out.begin());
    return out;
}
} // namespace

struct np2p_engine {
    std::unique_ptr<p2p::Session> session;
    // Declared after session so it is destroyed first (it references it).
    std::unique_ptr<p2p::TransferManager> transfer;
    np2p_transfer *transfer_handle = nullptr; // non-owning backlink to detach on engine destroy
    bool named_transfer_ids = false;
    np2p_config_t cfg{}; // shallow copy of function pointers + user (strings owned by SessionConfig)
};

struct np2p_transfer {
    np2p_engine_t *engine = nullptr;
    np2p_transfer_config_t cfg{};
};

struct np2p_prepared_file {
    std::shared_ptr<const p2p::PreparedFile> file;
};

struct np2p_file_preparation {
    p2p::FilePreparation work;
};

struct np2p_identity {
    p2p::Key seed = p2p::random_key();
    ~np2p_identity() { OPENSSL_cleanse(seed.data(), seed.size()); }
};

extern "C" {

const char *np2p_version(void) { return NATIVEP2P_CAPI_VERSION; }

const char *np2p_last_error(void) { return last_error.c_str(); }

np2p_engine_t *np2p_engine_create(const np2p_config_t *config) {
    auto engine = std::make_unique<np2p_engine>();
    try {
        if (!config || !config->room)
            throw std::invalid_argument("np2p config and room are required");
        engine->cfg = *config;
        p2p::SessionConfig cfg;
        if (config->preset && *config->preset)
            cfg.sdk = p2p::sdk_preset(p2p::sdk_preset_from_string(config->preset));
        if (config->signal_host)
            cfg.signal_host = config->signal_host;
        if (config->signal_port)
            cfg.signal_port = config->signal_port;
        cfg.signal_plain = config->signal_plain != 0;
        if (config->signal_ca_file)
            cfg.signal_ca_file = config->signal_ca_file;
        if (config->signal_server_name)
            cfg.signal_server_name = config->signal_server_name;
        if (config->signal_token)
            cfg.signal_token = config->signal_token;
        if (config->https_proxy)
            cfg.https_proxy = config->https_proxy;
        cfg.room = config->room;
        cfg.offer = config->offer != 0;
        if (config->lan_discovery_target)
            cfg.lan_discovery_target = config->lan_discovery_target;
        if (config->connect_timeout_seconds > 0)
            cfg.connect_timeout_seconds = config->connect_timeout_seconds;
        if (config->transport_reliable_stream)
            cfg.sdk.transport_mode = p2p::TransportMode::ReliableStream;
        if (config->psk_hex)
            cfg.psk = parse_hex32(config->psk_hex);
        if (config->identity_seed_hex)
            cfg.identity_seed = parse_hex32(config->identity_seed_hex);
        if (config->peer_identity_public_hex)
            cfg.peer_identity_public = parse_hex32(config->peer_identity_public_hex);
        if (config->turn_host) {
            const std::string host = config->turn_host;
            const std::uint16_t port = config->turn_port ? config->turn_port : 3478;
            const std::string user = config->turn_username ? config->turn_username : "";
            const std::string pass = config->turn_password ? config->turn_password : "";
            cfg.sdk.turn_credential_provider = [host, port, user, pass] {
                return p2p::TurnCredentials{host, port, user, pass};
            };
            if (cfg.sdk.relay_mode == p2p::RelayMode::Off)
                cfg.sdk.relay_mode = p2p::RelayMode::ManagedTurn;
        }
        p2p::SessionCallbacks cb;
        np2p_engine *raw = engine.get();
        if (config->on_state)
            cb.on_state = [raw](const std::string &state) { raw->cfg.on_state(raw->cfg.user, state.c_str()); };
        if (config->on_datagram)
            cb.on_datagram = [raw](const p2p::Bytes &data) {
                raw->cfg.on_datagram(raw->cfg.user, data.data(), data.size());
            };
        if (config->on_stream_data)
            cb.on_stream_data = [raw](std::uint32_t id, const p2p::Bytes &data) {
                raw->cfg.on_stream_data(raw->cfg.user, id, data.data(), data.size());
            };
        if (config->on_stream_eof)
            cb.on_stream_eof = [raw](std::uint32_t id) { raw->cfg.on_stream_eof(raw->cfg.user, id); };
        if (config->on_path)
            cb.on_path = [raw](const std::string &path) { raw->cfg.on_path(raw->cfg.user, path.c_str()); };
        if (config->on_error)
            cb.on_error = [raw](const std::string &error) { raw->cfg.on_error(raw->cfg.user, error.c_str()); };
        if (config->on_error_code)
            cb.on_error_code = [raw](p2p::SessionError code, const std::string &error) {
                raw->cfg.on_error_code(raw->cfg.user, static_cast<int>(code), error.c_str());
            };
        if (config->confirm_pairing) {
            cfg.pairing_confirm = [raw](const std::string &sas) {
                return raw->cfg.confirm_pairing(raw->cfg.user, sas.c_str()) != 0;
            };
        }
        engine->session = std::make_unique<p2p::Session>(std::move(cfg), std::move(cb));
        return engine.release();
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

np2p_identity_t *np2p_identity_create(void) {
    try {
        return new np2p_identity;
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

void np2p_identity_destroy(np2p_identity_t *identity) { delete identity; }

np2p_engine_t *np2p_external_create(const np2p_external_config_v1 *config) {
    return np2p_external_create_with_identity(config, nullptr);
}

np2p_engine_t *np2p_external_create_with_identity(const np2p_external_config_v1 *config,
                                                 const np2p_identity_t *identity) {
    return np2p_external_create_with_ice_timeout(config, identity, 0);
}

np2p_engine_t *np2p_external_create_with_ice_timeout(const np2p_external_config_v1 *config,
                                                    const np2p_identity_t *identity,
                                                    int no_response_seconds) {
    try {
        if (!config || config->abi_version != NP2P_EXTERNAL_ABI_V1 || !config->room ||
            !config->send_signal || !config->confirm_pairing || config->stun_count > 16 ||
            (config->stun_count && !config->stun_servers))
            throw std::invalid_argument("Invalid external signaling configuration");
        p2p::SessionConfig cfg;
        cfg.room = config->room;
        cfg.offer = config->offer != 0;
        cfg.sdk.signaling_mode = p2p::SignalingMode::External;
        cfg.sdk.identity_mode = p2p::IdentityMode::X25519Identity;
        cfg.sdk.transport_mode = p2p::TransportMode::ReliableStream;
        cfg.sdk.data_plane_mode = p2p::DataPlaneMode::QuicV1;
        cfg.identity_seed = identity ? identity->seed : p2p::random_key();
        if (config->bind_address)
            cfg.bind_address = config->bind_address;
        if (config->connect_timeout_seconds)
            cfg.connect_timeout_seconds = config->connect_timeout_seconds;
        cfg.ice_no_response_seconds = no_response_seconds;
        for (size_t i = 0; i < config->stun_count; ++i) {
            if (!config->stun_servers[i])
                throw std::invalid_argument("Missing STUN server");
            cfg.sdk.stun_pool.push_back(p2p::endpoint(config->stun_servers[i]));
        }
        void *user = config->user;
        cfg.send_signal = [user, send = config->send_signal](const p2p::Bytes &frame) {
            send(user, frame.data(), frame.size());
        };
        cfg.pairing_confirm = [user, confirm = config->confirm_pairing](const std::string &sas) {
            return confirm(user, sas.c_str()) != 0;
        };
        p2p::SessionCallbacks cb;
        if (config->on_state)
            cb.on_state = [user, state = config->on_state](const std::string &s) { state(user, s.c_str()); };
        if (config->on_error)
            cb.on_error_code = [user, error = config->on_error](p2p::SessionError code, const std::string &) {
                error(user, static_cast<int>(code));
            };
        auto engine = std::make_unique<np2p_engine>();
        engine->named_transfer_ids = config->named_transfer_ids != 0;
        engine->session = std::make_unique<p2p::Session>(std::move(cfg), std::move(cb));
        return engine.release();
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

int np2p_external_start(np2p_engine_t *engine, const uint8_t peer_public[32]) {
    if (!engine || !peer_public || engine->session->sdk_config().signaling_mode != p2p::SignalingMode::External)
        return fail_with("Expected an external engine and peer public key");
    try {
        p2p::Key key;
        std::copy_n(peer_public, key.size(), key.begin());
        engine->session->start_with_peer(key);
        return 0;
    } catch (const std::exception &e) {
        return fail_with(e.what());
    }
}

int np2p_external_submit(np2p_engine_t *engine, const uint8_t *frame, size_t size) {
    if (!engine || !frame || !size || size > 8192)
        return fail_with("Invalid signaling frame");
    try {
        return engine->session->submit_signal(p2p::Bytes(frame, frame + size)) ? 0 :
               fail_with("External signaling queue closed or full");
    } catch (const std::exception &e) {
        return fail_with(e.what());
    }
}

int np2p_engine_start(np2p_engine_t *engine) {
    if (!engine || !engine->session)
        return fail_with("engine is null");
    try {
        engine->session->start();
        return 0;
    } catch (const std::exception &e) {
        return fail_with(e.what());
    }
}

int np2p_engine_restart(np2p_engine_t *engine) {
    if (!engine || !engine->session)
        return fail_with("engine is null");
    try {
        engine->session->restart();
        return 0;
    } catch (const std::exception &e) {
        return fail_with(e.what());
    }
}

int np2p_diagnostics_json(np2p_engine_t *engine, char *buffer, size_t capacity) {
    if (!engine || !engine->session)
        return fail_with("engine is null"), -1;
    const auto d = engine->session->diagnostics();
    auto esc = [](const std::string &text) {
        static constexpr char hexdigits[] = "0123456789abcdef";
        std::string out;
        for (const unsigned char c : text) {
            switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(hexdigits[c >> 4]);
                    out.push_back(hexdigits[c & 15]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
            }
        }
        return out;
    };
    const std::string json =
        "{\"connected\":" + std::string(d.connected ? "true" : "false") +
        ",\"path\":\"" + esc(d.path) + "\",\"ice_state\":\"" + esc(d.ice_state) +
        "\",\"selected_local\":\"" + esc(d.selected_local) + "\",\"selected_remote\":\"" +
        esc(d.selected_remote) + "\",\"nat_profile\":\"" + esc(d.nat_profile) +
        "\",\"data_plane\":\"" + esc(d.data_plane) +
        "\",\"cwnd_bytes\":" + std::to_string(d.data_plane.empty() ? 0 : d.cwnd_bytes) +
        ",\"bytes_in_flight\":" + std::to_string(d.bytes_in_flight) +
        ",\"datagrams_sent\":" + std::to_string(d.datagrams_sent) +
        ",\"datagrams_received\":" + std::to_string(d.datagrams_received) +
        ",\"stream_bytes_sent\":" + std::to_string(d.stream_bytes_sent) +
        ",\"stream_bytes_received\":" + std::to_string(d.stream_bytes_received) +
        ",\"retransmits\":" + std::to_string(d.retransmits) +
        ",\"dropped_outbound\":" + std::to_string(d.dropped_outbound) +
        ",\"relay_bytes_transmitted\":" + std::to_string(d.relay_bytes_transmitted) +
        ",\"rtt_ema_ms\":" + std::to_string(d.rtt_ema_ms) +
        ",\"ice_candidate_pairs\":" + std::to_string(d.ice_candidate_pairs) +
        ",\"ice_failed_candidate_pairs\":" + std::to_string(d.ice_failed_candidate_pairs) +
        ",\"binding_requests_authenticated\":" + std::to_string(d.binding_requests_authenticated) +
        ",\"check_responses_authenticated\":" + std::to_string(d.check_responses_authenticated) +
        "}";
    if (buffer && capacity > json.size())
        std::memcpy(buffer, json.c_str(), json.size() + 1);
    return static_cast<int>(json.size());
}

void np2p_engine_stop(np2p_engine_t *engine) {
    if (engine && engine->session)
        engine->session->stop();
}

void np2p_engine_destroy(np2p_engine_t *engine) {
    if (!engine)
        return;
    engine->transfer.reset(); // must precede the session it references
    if (engine->transfer_handle) {
        engine->transfer_handle->engine = nullptr;
        engine->transfer_handle = nullptr;
    }
    if (engine->session)
        engine->session->stop();
    delete engine;
}

int np2p_send_datagram(np2p_engine_t *engine, const uint8_t *data, size_t len) {
    if (!engine || !engine->session || (!data && len != 0))
        return -1;
    return engine->session->send_datagram(p2p::Bytes(data, data + len)) ? 0 : -1;
}

int np2p_stream_write(np2p_engine_t *engine, uint32_t stream_id, const uint8_t *data, size_t len) {
    if (!engine || !engine->session || (!data && len != 0))
        return -1;
    return engine->session->stream_write(stream_id, p2p::Bytes(data, data + len)) ? 0 : -1;
}

int np2p_stream_close(np2p_engine_t *engine, uint32_t stream_id) {
    if (!engine || !engine->session)
        return -1;
    return engine->session->stream_close(stream_id) ? 0 : -1;
}

int np2p_connected(np2p_engine_t *engine) {
    return engine && engine->session && engine->session->connected() ? 1 : 0;
}

np2p_transfer_t *np2p_transfer_create(np2p_engine_t *engine, const np2p_transfer_config_t *config) {
    return np2p_transfer_create_with_pause(engine, config, nullptr);
}

np2p_transfer_t *np2p_transfer_create_with_pause(np2p_engine_t *engine,
                                                 const np2p_transfer_config_t *config,
                                                 np2p_on_pause_t on_pause) {
    return np2p_transfer_create_with_events(engine, config, on_pause, nullptr);
}

np2p_transfer_t *np2p_transfer_create_with_events(np2p_engine_t *engine,
                                                  const np2p_transfer_config_t *config,
                                                  np2p_on_pause_t on_pause, np2p_on_verify_t on_verify) {
    if (!engine || !engine->session) {
        fail_with("engine is null");
        return nullptr;
    }
    if (engine->transfer) {
        fail_with("a transfer manager is already attached to this engine");
        return nullptr;
    }
    try {
        auto transfer = std::make_unique<np2p_transfer>();
        transfer->engine = engine;
        if (config)
            transfer->cfg = *config;
        const np2p_transfer_config_t *tcfg = &transfer->cfg;
        p2p::TransferConfig cfg;
        cfg.named_transfer_ids = engine->named_transfer_ids;
        if (tcfg->save_dir)
            cfg.save_dir = tcfg->save_dir;
        if (tcfg->chunk_size)
            cfg.chunk_size = tcfg->chunk_size;
        cfg.relay_limit_bytes = tcfg->relay_limit_bytes;
        cfg.allow_relay_bulk = tcfg->allow_relay_bulk != 0;
        // Forward raw (non-transfer) streams to the engine's own handlers.
        np2p_engine *raw = engine;
        if (raw->cfg.on_stream_data)
            cfg.host_on_stream_data = [raw](std::uint32_t id, const p2p::Bytes &data) {
                raw->cfg.on_stream_data(raw->cfg.user, id, data.data(), data.size());
            };
        if (raw->cfg.on_stream_eof)
            cfg.host_on_stream_eof = [raw](std::uint32_t id) { raw->cfg.on_stream_eof(raw->cfg.user, id); };
        p2p::TransferCallbacks cb;
        np2p_transfer *raw_transfer = transfer.get();
        if (on_pause)
            cb.on_pause = [raw_transfer, on_pause](std::uint64_t tid, bool paused) {
                on_pause(raw_transfer->cfg.user, tid, paused ? 1 : 0);
            };
        if (on_verify)
            cb.on_verify = [raw_transfer, on_verify](std::uint64_t tid, const std::string &name,
                                                     bool resuming, std::uint64_t processed, std::uint64_t total) {
                on_verify(raw_transfer->cfg.user, tid, name.c_str(), resuming ? 1 : 0, processed, total);
            };
        if (tcfg->on_offer)
            cb.on_offer = [raw_transfer](const p2p::TransferMeta &meta) {
                return raw_transfer->cfg.on_offer(raw_transfer->cfg.user, meta.transfer_id, meta.name.c_str(),
                                                  meta.total_size, meta.chunk_size, meta.chunk_count,
                                                  meta.merkle_root_hex.c_str(), meta.resume_from_bytes) != 0;
            };
        if (tcfg->on_progress)
            cb.on_progress = [raw_transfer](std::uint64_t tid, std::uint64_t done, std::uint64_t total,
                                            double speed) {
                raw_transfer->cfg.on_progress(raw_transfer->cfg.user, tid, done, total, speed);
            };
        if (tcfg->on_complete)
            cb.on_complete = [raw_transfer](std::uint64_t tid, const std::string &path,
                                            const std::string &sha256_hex) {
                raw_transfer->cfg.on_complete(raw_transfer->cfg.user, tid, path.c_str(), sha256_hex.c_str());
            };
        if (tcfg->on_error)
            cb.on_error = [raw_transfer](std::uint64_t tid, const std::string &error) {
                raw_transfer->cfg.on_error(raw_transfer->cfg.user, tid, error.c_str());
            };
        engine->transfer = std::make_unique<p2p::TransferManager>(*engine->session, std::move(cfg), std::move(cb));
        engine->transfer_handle = transfer.get();
        return transfer.release();
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

void np2p_transfer_destroy(np2p_transfer_t *transfer) {
    if (!transfer)
        return;
    if (transfer->engine) {
        transfer->engine->transfer.reset();
        transfer->engine->transfer_handle = nullptr;
        transfer->engine = nullptr;
    }
    delete transfer;
}

uint64_t np2p_transfer_send_file(np2p_transfer_t *transfer, const char *file_path) {
    if (!transfer || !transfer->engine || !transfer->engine->transfer || !file_path) {
        fail_with("transfer manager is not attached");
        return 0;
    }
    try {
        return transfer->engine->transfer->send_file(file_path);
    } catch (const std::exception &e) {
        fail_with(e.what());
        return 0;
    }
}

uint64_t np2p_transfer_send_file_as(np2p_transfer_t *transfer, const char *file_path,
                                    const char *name, int (*cancelled)(void *), void *user) {
    if (!transfer || !transfer->engine || !file_path || !name) {
        fail_with("Missing transfer manager, path or filename");
        return 0;
    }
    try {
        return transfer->engine->transfer->send_file_as(
            file_path, name, [=] { return cancelled && cancelled(user); });
    } catch (const std::exception &e) {
        fail_with(e.what());
        return 0;
    }
}

np2p_prepared_file_t *np2p_transfer_prepare(np2p_transfer_t *transfer, const char *file_path,
                                            int (*cancelled)(void *), void *user) {
    if (!transfer || !transfer->engine || !file_path) {
        fail_with("Missing transfer manager or path");
        return nullptr;
    }
    try {
        auto file = transfer->engine->transfer->prepare_file(
            file_path, [=] { return cancelled && cancelled(user); });
        return file ? new np2p_prepared_file{std::move(file)} : nullptr;
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

np2p_file_preparation_t *np2p_file_preparation_create(const char *file_path, uint32_t chunk_size) {
    if (!file_path) {
        fail_with("Missing source path");
        return nullptr;
    }
    try {
        return new np2p_file_preparation{
            p2p::FilePreparation(file_path, chunk_size ? chunk_size : p2p::TransferConfig{}.chunk_size)};
    } catch (const std::exception &e) {
        fail_with(e.what());
        return nullptr;
    }
}

int np2p_file_preparation_step(np2p_file_preparation_t *preparation, uint64_t *processed,
                               uint64_t *total, np2p_prepared_file_t **result) {
    if (!preparation || !processed || !total || !result)
        return fail_with("Missing file preparation or output");
    *result = nullptr;
    try {
        auto file = preparation->work.step();
        *processed = preparation->work.processed();
        *total = preparation->work.total();
        if (!file)
            return 0;
        *result = new np2p_prepared_file{std::move(file)};
        return 1;
    } catch (const std::exception &e) {
        return fail_with(e.what());
    }
}

void np2p_file_preparation_destroy(np2p_file_preparation_t *preparation) { delete preparation; }

uint64_t np2p_transfer_send_prepared(np2p_transfer_t *transfer, const np2p_prepared_file_t *file,
                                    const char *name) {
    if (!transfer || !transfer->engine || !file || !name) {
        fail_with("Missing transfer manager, prepared file or filename");
        return 0;
    }
    try {
        return transfer->engine->transfer->send_prepared(file->file, name);
    } catch (const std::exception &e) {
        fail_with(e.what());
        return 0;
    }
}

void np2p_prepared_file_destroy(np2p_prepared_file_t *file) { delete file; }

int np2p_transfer_set_paused(np2p_transfer_t *transfer, uint64_t transfer_id, int paused) {
    if (!transfer || !transfer->engine || !transfer->engine->transfer)
        return fail_with("transfer manager is not attached");
    return transfer->engine->transfer->set_paused(transfer_id, paused != 0) ? 1 : 0;
}

int np2p_transfer_cancel(np2p_transfer_t *transfer, uint64_t transfer_id) {
    if (!transfer || !transfer->engine || !transfer->engine->transfer)
        return fail_with("transfer manager is not attached");
    transfer->engine->transfer->cancel(transfer_id);
    return 0;
}

int np2p_identity_public_key(np2p_engine_t *engine, uint8_t out_public_key[32]) {
    if (!engine || !engine->session || !out_public_key)
        return 0;
    const auto pub = engine->session->identity_public_key();
    if (std::all_of(pub.begin(), pub.end(), [](std::uint8_t b) { return b == 0; }))
        return 0;
    std::copy(pub.begin(), pub.end(), out_public_key);
    return 1;
}

} // extern "C"
