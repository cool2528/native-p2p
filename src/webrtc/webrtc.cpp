#include "p2p/webrtc.hpp"
#include <juice/juice_ext.h>
#include <rtc/rtc.hpp>

#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace p2p {
namespace {
constexpr std::size_t message_limit = 64 * 1024;
constexpr std::size_t candidate_limit = 128;

struct Mapping {
    std::array<char, 128> address{};
    std::uint16_t port = 0;
    std::uint32_t count = 0;
    std::uint8_t profile = NP2P_RTC_UNOBSERVED;

    void observe(const char *ip, std::uint16_t mapped) {
        if (!count++) {
            std::memcpy(address.data(), ip, std::strlen(ip) + 1);
            port = mapped;
            profile = NP2P_RTC_SINGLE;
        } else if (std::strcmp(address.data(), ip) != 0) {
            profile = NP2P_RTC_ADDRESS_CHANGED;
        } else if (profile < NP2P_RTC_PORT_CHANGED) {
            profile = static_cast<std::uint8_t>(port == mapped ? NP2P_RTC_STABLE : NP2P_RTC_PORT_CHANGED);
        }
    }
};

struct IceWatch {
    std::mutex lifetime, samples;
    juice_agent_t *agent = nullptr;
    std::uint32_t probes = 0;
    Mapping ipv4, ipv6;

    // The agent lock is already held. Never take lifetime or call ICE here.
    static void mapped(const char *, uint16_t, const char *ip, uint16_t port, void *user) {
        auto &watch = *static_cast<IceWatch *>(user);
        std::lock_guard<std::mutex> guard(watch.samples);
        auto &family = std::strchr(ip, ':') ? watch.ipv6 : watch.ipv4;
        family.observe(ip, port);
    }
};

rtc::Configuration make_config(const WebRtcConfig &cfg, const std::shared_ptr<IceWatch> &watch) {
    if (cfg.label.empty() || cfg.label.size() > 255 || cfg.high_water < 2 * message_limit ||
        !cfg.port_begin || cfg.port_begin > cfg.port_end || cfg.stun_urls.size() > 16)
        throw std::invalid_argument("Invalid WebRTC channel configuration");

    rtc::Configuration config;
    config.onJuiceAgent = [watch](juice_agent_t *agent) {
        std::lock_guard<std::mutex> guard(watch->lifetime);
        watch->agent = agent;
    };
    config.maxMessageSize = message_limit;
    config.portRangeBegin = cfg.port_begin;
    config.portRangeEnd = cfg.port_end;
    if (!cfg.bind_address.empty())
        config.bindAddress = cfg.bind_address;
    for (const auto &url : cfg.stun_urls) {
        if (url.compare(0, 5, "stun:") != 0)
            throw std::invalid_argument("Expected a STUN URL");
        config.iceServers.emplace_back(url);
    }
    if (!cfg.turn_only.empty()) {
        if (!cfg.stun_urls.empty() || cfg.turn_only.size() > 2)
            throw std::invalid_argument("Expected one or two TURN servers only");
        config.iceTransportPolicy = rtc::TransportPolicy::Relay;
        for (const auto &turn : cfg.turn_only) {
            const auto query = turn.url.find('?');
            if (turn.url.compare(0, 5, "turn:") != 0 || turn.url.size() > 512 ||
                turn.url.find_first_of("@# \t\r\n/") != std::string::npos ||
                (query != std::string::npos && turn.url.substr(query) != "?transport=udp") ||
                turn.username.empty() || turn.credential.empty() ||
                turn.username.size() > 512 || turn.credential.size() > 1024)
                throw std::invalid_argument("Expected TURN UDP endpoint and credentials");
            rtc::IceServer server(turn.url);
            if (!server.port || server.relayType != rtc::IceServer::RelayType::TurnUdp)
                throw std::invalid_argument("Invalid TURN UDP endpoint");
            server.username = turn.username;
            server.password = turn.credential;
            config.iceServers.emplace_back(std::move(server));
        }
    }
    return config;
}
} // namespace

struct WebRtcPeer::Impl {
    using Event = WebRtcEvent;
    using Channel = std::shared_ptr<rtc::DataChannel>;
    using State = rtc::PeerConnection::State;

    WebRtcConfig config;
    Callback callback;
    std::shared_ptr<IceWatch> watch = std::make_shared<IceWatch>();
    rtc::PeerConnection pc;
    Channel channel;
    std::atomic<bool> closing{false};
    std::mutex local_mutex;
    bool started = false, local_set = false, remote_set = false;
    std::vector<rtc::Candidate> local_pending, remote_pending;

    Impl(WebRtcConfig cfg, Callback cb)
        : config(std::move(cfg)), callback(std::move(cb)), pc(make_config(config, watch)) {
        if (!callback)
            throw std::invalid_argument("Missing WebRTC event handler");
    }

    void emit(Event event, std::string_view data = {}, std::string_view mid = {}) const {
        if (!closing)
            callback(event, data, mid);
    }

    void bind(Channel dc) {
        const auto reliability = dc->reliability();
        if (std::atomic_load(&channel) || dc->label() != config.label || reliability.unordered ||
            reliability.maxPacketLifeTime || reliability.maxRetransmits) {
            dc->close();
            emit(Event::Error, "unexpected-channel");
            return;
        }
        std::atomic_store(&channel, dc);
        dc->setBufferedAmountLowThreshold(config.high_water / 2);
        dc->onBufferedAmountLow([this] { emit(Event::Writable); });
        dc->onError([this](const std::string &) { emit(Event::Error, "channel"); });
        dc->onClosed([this] { emit(Event::State, "closed"); });
        dc->onOpen([this] { emit(Event::State, "open"); });
        dc->onMessage([this](rtc::binary bytes) {
            emit(Event::Binary, {reinterpret_cast<const char *>(bytes.data()), bytes.size()});
        }, [this](std::string text) { emit(Event::Text, text); });
    }

    void start() {
        if (started || closing)
            throw std::logic_error("WebRTC peer already started or closed");
        started = true;
        pc.onLocalDescription([this](rtc::Description sdp) {
            const std::lock_guard<std::mutex> lock(local_mutex);
            emit(config.offer ? Event::Offer : Event::Answer, std::string(sdp));
            local_set = true;
            for (const auto &candidate : local_pending)
                emit(Event::Candidate, candidate.candidate(), candidate.mid());
            local_pending.clear();
        });
        pc.onLocalCandidate([this](rtc::Candidate candidate) {
            const std::lock_guard<std::mutex> lock(local_mutex);
            if (local_set)
                emit(Event::Candidate, candidate.candidate(), candidate.mid());
            else
                local_pending.push_back(std::move(candidate));
        });
        pc.onStateChange([this](State state) {
            switch (state) {
            case State::Connecting: emit(Event::State, "connecting"); break;
            case State::Connected: emit(Event::State, "connected"); break;
            case State::Disconnected: emit(Event::State, "disconnected"); break;
            case State::Closed: emit(Event::State, "closed"); break;
            case State::Failed: emit(Event::Error, "connection"); break;
            case State::New: break;
            }
        });
        pc.onDataChannel([this](Channel dc) { bind(std::move(dc)); });
        if (config.offer)
            bind(pc.createDataChannel(config.label));
    }

    void close() {
        if (closing.exchange(true))
            return;
        // resetCallbacks synchronizes with each callback in libdatachannel.
        // Stop onDataChannel first so it can no longer install handlers.
        pc.resetCallbacks();
        if (auto dc = std::atomic_exchange(&channel, Channel{})) {
            dc->resetCallbacks();
            dc->close();
        }
        pc.close();
    }
};

WebRtcPeer::WebRtcPeer(WebRtcConfig config, Callback callback)
    : impl_(std::make_unique<Impl>(std::move(config), std::move(callback))) {}

WebRtcPeer::~WebRtcPeer() { close(); }
void WebRtcPeer::start() { impl_->start(); }
void WebRtcPeer::close() { impl_->close(); }
void WebRtcPeer::cleanup() { rtc::Cleanup().wait(); }

void WebRtcPeer::set_remote_description(bool offer, const std::string &sdp) {
    auto &p = *impl_;
    if (!p.started || p.closing || p.remote_set || offer == p.config.offer ||
        sdp.empty() || sdp.size() > message_limit)
        throw std::invalid_argument("Unexpected remote description");
    p.pc.setRemoteDescription(rtc::Description(sdp, offer ? "offer" : "answer"));
    p.remote_set = true;
    for (auto &candidate : p.remote_pending)
        p.pc.addRemoteCandidate(std::move(candidate));
    p.remote_pending.clear();
}

void WebRtcPeer::add_remote_candidate(const std::string &candidate, const std::string &mid) {
    auto &p = *impl_;
    if (!p.started || p.closing || candidate.size() > 4096 || mid.size() > 255)
        throw std::invalid_argument("Unexpected remote candidate");
    // Firefox sends an empty candidate at end-of-candidates. libjuice does
    // not need this notification to complete its connectivity checks.
    if (candidate.empty())
        return;
    if (p.remote_pending.size() >= candidate_limit)
        throw std::invalid_argument("Too many pending remote candidates");
    rtc::Candidate parsed(candidate, mid);
    if (p.remote_set)
        p.pc.addRemoteCandidate(std::move(parsed));
    else
        p.remote_pending.push_back(std::move(parsed));
}

int WebRtcPeer::probe_stun(const char *numeric_host, std::uint16_t port) {
    const auto &p = *impl_;
    if (!p.started || p.closing || !p.config.turn_only.empty())
        return -1;
    auto &watch = *p.watch;
    std::lock_guard<std::mutex> guard(watch.lifetime);
    if (!watch.agent)
        return 0;
    const int rc = p2p_juice_probe_stun(watch.agent, numeric_host, port, IceWatch::mapped, &watch);
    if (rc == JUICE_ERR_NOT_AVAIL)
        return 0;
    if (rc != JUICE_ERR_SUCCESS)
        return -1;
    ++watch.probes;
    return 1;
}

np2p_rtc_stats_v1 WebRtcPeer::stats() {
    auto &pc = impl_->pc;
    np2p_rtc_stats_v1 out{};
    out.bytes_sent = pc.bytesSent();
    out.bytes_received = pc.bytesReceived();
    if (const auto rtt = pc.rtt())
        out.rtt_ms = static_cast<std::uint32_t>(rtt->count());
    rtc::Candidate local, remote;
    if (pc.getSelectedCandidatePair(&local, &remote)) {
        out.local_type = static_cast<std::uint8_t>(local.type());
        out.remote_type = static_cast<std::uint8_t>(remote.type());
        out.local_port = local.port().value_or(0);
        out.remote_port = remote.port().value_or(0);
        out.family = remote.family() == rtc::Candidate::Family::Ipv6 ? 6 :
                     remote.family() == rtc::Candidate::Family::Ipv4 ? 4 : 0;
    }
    auto &watch = *impl_->watch;
    std::lock_guard<std::mutex> guard(watch.lifetime);
    p2p_juice_ice_diagnostics_t ice{};
    if (watch.agent && p2p_juice_get_ice_diagnostics(watch.agent, &ice) == JUICE_ERR_SUCCESS) {
        out.checks_sent = ice.check_send_attempts;
        out.checks_failed = ice.check_send_errors;
        out.unreachable = ice.network_unreachable_errors;
        out.requests_received = ice.binding_requests_authenticated;
        out.responses_received = ice.check_responses_authenticated;
        out.pairs = ice.candidate_pairs;
        out.pairs_failed = ice.failed_candidate_pairs;
        if (!out.local_port)
            out.local_port = ice.local_port;
    }
    out.probes_sent = watch.probes;
    std::lock_guard<std::mutex> samples(watch.samples);
    out.mappings_ipv4 = watch.ipv4.count;
    out.mappings_ipv6 = watch.ipv6.count;
    out.mapping_ipv4 = watch.ipv4.profile;
    out.mapping_ipv6 = watch.ipv6.profile;
    return out;
}

WebRtcSend WebRtcPeer::send(std::string_view bytes, bool binary) {
    const auto dc = std::atomic_load(&impl_->channel);
    if (impl_->closing || !dc || !dc->isOpen() || bytes.size() > message_limit ||
        bytes.size() > dc->maxMessageSize())
        return WebRtcSend::Error;
    if (dc->bufferedAmount() > impl_->config.high_water - bytes.size())
        return WebRtcSend::Blocked;
    // A false result from libdatachannel means it accepted and queued the message.
    if (binary)
        dc->send(reinterpret_cast<const rtc::byte *>(bytes.data()), bytes.size());
    else
        dc->send(std::string(bytes));
    return WebRtcSend::Accepted;
}

} // namespace p2p
