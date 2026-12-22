// Local interoperability fixture. The driver forwards SDP/ICE over Lumen's
// signaling channel. File bytes travel exclusively over the DataChannel.
#include "p2p/webrtc.hpp"
#include <vector>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>

namespace {
using Json = nlohmann::json;
constexpr std::size_t chunk = 16 * 1024;
constexpr std::size_t window = 1024 * 1024;
using Event = p2p::WebRtcEvent;

void emit(const Json &message) {
    static std::mutex output;
    const std::lock_guard<std::mutex> lock(output);
    std::cout << message.dump() << std::endl;
}

// One bounded, in-memory round trip. No filenames from the network are opened.
class RoundTrip {
    enum class Phase { Meta, Receiving, Ready, Ack, Complete, Finished };
    std::unique_ptr<p2p::WebRtcPeer> peer;
    Phase phase = Phase::Meta;
    std::size_t size = 0, acknowledged = 0, sent = 0;
    std::string bytes;
    std::string id, attempt;
    const std::string bind_address;

    void control(Json msg) const {
        msg["id"] = id;
        msg["attempt"] = attempt;
        if (peer->send(msg.dump(), false) != p2p::WebRtcSend::Accepted)
            throw std::runtime_error("Control send failed");
    }

    void sendWindow() {
        if (sent == size) {
            phase = Phase::Complete;
            control({{"k", "done"}, {"size", size}});
            return;
        }
        phase = Phase::Ack;
        const auto end = std::min(size, sent + window);
        while (sent < end) {
            const auto length = std::min(chunk, end - sent);
            if (peer->send(std::string_view(bytes).substr(sent, length), true) != p2p::WebRtcSend::Accepted)
                throw std::runtime_error("File send failed");
            sent += length;
        }
    }

    void receive(Event event, std::string_view message) {
        if (event == Event::Binary) {
            if (phase != Phase::Receiving || message.size() > size - bytes.size())
                throw std::runtime_error("Unexpected file chunk");
            bytes.append(message);
            if (bytes.size() - acknowledged >= window || bytes.size() == size) {
                acknowledged = bytes.size();
                control({{"k", "ack"}, {"received", acknowledged}});
            }
            return;
        }

        const auto msg = Json::parse(message);
        const auto kind = msg.at("k").get<std::string>();
        if (phase == Phase::Meta && kind == "meta" && msg.at("flow") == 1) {
            id = msg.at("id").get<std::string>();
            attempt = msg.at("attempt").get<std::string>();
            size = msg.at("size").get<std::size_t>();
            if (size > 2 * window)
                throw std::runtime_error("Probe payload exceeds 2 MiB");
            phase = Phase::Receiving;
            control({{"k", "ready"}});
            return;
        }
        if (msg.at("id") != id || msg.at("attempt") != attempt)
            throw std::runtime_error("Wrong transfer");
        if (phase == Phase::Receiving && kind == "done" && bytes.size() == size) {
            control({{"k", "complete"}});
            id = "echo" + id;
            attempt = "nativeecho001";
            Json file = {{"id", id}, {"name", "native-echo.bin"}, {"size", size},
                         {"mime", "application/octet-stream"}, {"mode", "p2p"}};
            emit({{"kind", "announce"}, {"file", file}});
            phase = Phase::Ready;
            file["k"] = "meta";
            file["flow"] = 1;
            control(file);
        } else if (phase == Phase::Ready && kind == "ready" && msg.value("offset", 0) == 0) {
            sendWindow();
        } else if (phase == Phase::Ack && kind == "ack" && msg.at("received") == sent) {
            sendWindow();
        } else if (phase == Phase::Complete && kind == "complete") {
            phase = Phase::Finished;
            emit({{"kind", "verified"}, {"bytes", size}});
        } else {
            throw std::runtime_error("Unexpected transfer control");
        }
    }

    void on_event(Event event, std::string_view data, std::string_view mid) {
        switch (event) {
        case Event::Offer:
        case Event::Answer:
            emit({{"kind", event == Event::Offer ? "offer" : "answer"}, {"sdp", data}});
            break;
        case Event::Candidate:
            emit({{"kind", "ice"}, {"candidate", {{"candidate", data}, {"sdpMid", mid}}}});
            break;
        case Event::State:
            if (data == "open")
                emit({{"kind", "open"}});
            break;
        case Event::Error:
            emit({{"kind", "error"}, {"stage", data}});
            break;
        case Event::Binary:
        case Event::Text:
            try {
                receive(event, data);
            } catch (const std::exception &) {
                emit({{"kind", "error"}, {"stage", "file"}});
            }
            break;
        case Event::Writable: break;
        }
    }

public:
    explicit RoundTrip(const char *address) : bind_address(address) {}
    ~RoundTrip() { peer.reset(); }

    void signal(const Json &msg) {
        const auto kind = msg.at("kind").get<std::string>();
        if (!peer) {
            p2p::WebRtcConfig cfg;
            cfg.bind_address = bind_address;
            cfg.offer = kind == "start";
            peer = std::make_unique<p2p::WebRtcPeer>(std::move(cfg),
                [this](auto type, auto data, auto mid) { on_event(type, data, mid); });
            peer->start();
        }
        if (kind == "offer" || kind == "answer") {
            peer->set_remote_description(kind == "offer", msg.at("sdp").get<std::string>());
        } else if (kind == "ice") {
            const auto &c = msg.at("candidate");
            peer->add_remote_candidate(c.at("candidate").get<std::string>(), c.value("sdpMid", "0"));
        } else if (kind != "start") {
            throw std::runtime_error("Unexpected signaling message");
        }
    }
};

void run(const char *address) {
    RoundTrip round_trip(address);
    std::string line;
    while (std::getline(std::cin, line))
        round_trip.signal(Json::parse(line));
}
} // namespace

int main(int argc, char **argv) {
    try {
        const bool interfaces = argc == 2 && std::string(argv[1]) == "--local-interfaces";
        run(interfaces ? "" : "127.0.0.1");
        p2p::WebRtcPeer::cleanup();
    } catch (const std::exception &) {
        // Parser and transport exceptions may contain SDP or temporary credentials.
        emit({{"kind", "error"}, {"stage", "signaling"}});
        return 1;
    }
}
