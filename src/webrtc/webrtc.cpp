#include "p2p/webrtc.hpp"
#include <rtc/rtc.hpp>

#include <atomic>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace p2p {
namespace {
constexpr std::size_t message_limit = 64 * 1024;
constexpr std::size_t candidate_limit = 128;

rtc::Configuration make_config(const WebRtcConfig &cfg) {
    if (cfg.label.empty() || cfg.label.size() > 255 || cfg.high_water < 2 * message_limit ||
        !cfg.port_begin || cfg.port_begin > cfg.port_end || cfg.stun_urls.size() > 16)
        throw std::invalid_argument("Invalid WebRTC channel configuration");

    rtc::Configuration config;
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
    return config;
}
} // namespace

struct WebRtcPeer::Impl {
    using Event = WebRtcEvent;
    using Channel = std::shared_ptr<rtc::DataChannel>;
    using State = rtc::PeerConnection::State;

    WebRtcConfig config;
    Callback callback;
    rtc::PeerConnection pc;
    Channel channel;
    std::atomic<bool> closing{false};
    std::mutex local_mutex;
    bool started = false, local_set = false, remote_set = false;
    std::vector<rtc::Candidate> local_pending, remote_pending;

    Impl(WebRtcConfig cfg, Callback cb)
        : config(std::move(cfg)), callback(std::move(cb)), pc(make_config(config)) {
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
