#include "nativep2p/nativep2p.h"
#include "nativep2p/transfer.h"
#include "p2p/session.hpp"
#include "p2p/signaling.hpp"
#include "p2p/transfer.hpp"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace {
using namespace p2p;
int checks = 0;
void check(bool b, const char *m) {
    ++checks;
    if (!b)
        throw std::runtime_error(m);
}
template <typename F> bool wait_until(F &&pred, int seconds) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}
std::uint16_t free_tcp_port() {
#ifdef _WIN32
    WSADATA data{};
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        throw std::runtime_error("free port bind failed");
    socklen_t len = sizeof(addr);
    ::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    const std::uint16_t port = ntohs(addr.sin_port);
#ifdef _WIN32
    closesocket(fd);
    WSACleanup();
#else
    ::close(fd);
#endif
    return port;
}

p2p::SessionConfig broker_config(const std::string &room, bool offer, std::uint16_t port) {
    p2p::SessionConfig cfg;
    cfg.sdk = sdk_preset(SdkPreset::FreeDirectNoRelay);
    cfg.sdk.stun_pool.clear();
    cfg.sdk.prediction_mode = PredictionMode::Off;
    cfg.signal_host = "127.0.0.1";
    cfg.signal_port = port;
    cfg.signal_plain = true;
    cfg.room = room;
    cfg.offer = offer;
    cfg.connect_timeout_seconds = 30;
    for (std::size_t i = 0; i < cfg.psk.size(); ++i)
        cfg.psk[i] = static_cast<std::uint8_t>(i * 5 + 9);
    return cfg;
}

std::filesystem::path scratch_dir(const std::string &tag) {
    const auto base = std::filesystem::temp_directory_path() / ("nativep2p-transfer-" + tag);
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base);
    return base;
}

void write_pattern_file(const std::filesystem::path &path, std::size_t size, std::uint8_t seed) {
    Bytes data(size);
    for (std::size_t i = 0; i < size; ++i)
        data[i] = static_cast<std::uint8_t>(seed + (i % 251));
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out)
        throw std::runtime_error("scratch write failed");
}

Bytes read_all(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

struct PairState {
    std::mutex mutex;
    std::atomic<int> send_completed{0};
    std::atomic<int> recv_completed{0};
    std::atomic<int> send_errors{0};
    std::atomic<int> recv_errors{0};
    std::string send_done_path;
    std::string recv_done_path;
    std::string recv_done_sha;
    std::uint64_t offer_total = 0;
    std::uint64_t offer_chunks = 0;
    std::uint64_t offer_resume = 0;
    std::atomic<std::uint64_t> resumed_checked{0};
    std::atomic<std::uint64_t> final_checked{0};
    std::string host_bytes;
    bool host_eof = false;
    std::atomic<bool> hold_offer{false};
    // Set by the test body after the pair exists; read on the writer thread.
    std::atomic<TransferManager *> cancel_target{nullptr};
};

struct Pair {
    std::unique_ptr<Session> offer;
    std::unique_ptr<Session> answer;
    std::unique_ptr<TransferManager> offer_tm;
    std::unique_ptr<TransferManager> answer_tm;
};

Pair make_pair(const std::string &room, std::uint16_t port, const std::filesystem::path &recv_dir,
               std::uint32_t chunk_size, PairState &state, bool cancel_after_first_progress = false) {
    Pair pair;
    SessionCallbacks ocb, acb;
    acb.on_error = [&](const std::string &) {};
    ocb.on_error = [&](const std::string &) {};
    pair.offer = std::make_unique<Session>(broker_config(room, true, port), ocb);
    pair.answer = std::make_unique<Session>(broker_config(room, false, port), acb);

    TransferConfig ocfg;
    ocfg.chunk_size = chunk_size;
    TransferCallbacks ocb_t;
    ocb_t.on_complete = [&](std::uint64_t, const std::string &path, const std::string &) {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.send_done_path = path;
        ++state.send_completed;
    };
    ocb_t.on_error = [&](std::uint64_t, const std::string &) { ++state.send_errors; };
    pair.offer_tm = std::make_unique<TransferManager>(*pair.offer, ocfg, std::move(ocb_t));

    TransferConfig acfg;
    acfg.save_dir = recv_dir.string();
    acfg.chunk_size = chunk_size;
    acfg.host_on_stream_data = [&](std::uint32_t, const Bytes &data) {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.host_bytes.append(reinterpret_cast<const char *>(data.data()), data.size());
    };
    acfg.host_on_stream_eof = [&](std::uint32_t) {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.host_eof = true;
    };
    TransferCallbacks acb_t;
    acb_t.on_verify = [&](std::uint64_t tid, const std::string &, bool resuming, std::uint64_t done,
                          std::uint64_t total) {
        if (resuming && done == 0) {
            if (TransferManager *tm = state.cancel_target.load())
                tm->cancel(tid);
        }
        if (done == total)
            (resuming ? state.resumed_checked : state.final_checked) = done;
    };
    acb_t.on_offer = [&](const TransferMeta &meta) {
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            state.offer_total = meta.total_size;
            state.offer_chunks = meta.chunk_count;
            state.offer_resume = meta.resume_from_bytes;
        }
        return wait_until([&] { return !state.hold_offer.load(); }, 10);
    };
    acb_t.on_complete = [&](std::uint64_t, const std::string &path, const std::string &sha) {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.recv_done_path = path;
        state.recv_done_sha = sha;
        ++state.recv_completed;
    };
    acb_t.on_error = [&](std::uint64_t, const std::string &) { ++state.recv_errors; };
    if (cancel_after_first_progress) {
        // The test body points state.cancel_target at the live manager before
        // sending; `state` outlives every callback thread by construction.
        acb_t.on_progress = [&](std::uint64_t tid, std::uint64_t done, std::uint64_t, double) {
            // done==0 is the offer-time progress notice; cancel on real data.
            if (done > 0) {
                if (TransferManager *tm = state.cancel_target.load())
                    tm->cancel(tid);
            }
        };
    }
    pair.answer_tm = std::make_unique<TransferManager>(*pair.answer, acfg, std::move(acb_t));
    pair.offer->start();
    pair.answer->start();
    check(wait_until([&] { return pair.offer->connected() && pair.answer->connected(); }, 15),
          "transfer test sessions did not connect");
    return pair;
}

void teardown(Pair &pair) {
    pair.offer_tm.reset();
    pair.answer_tm.reset();
    if (pair.offer)
        pair.offer->stop();
    if (pair.answer)
        pair.answer->stop();
}

} // namespace

int run_transfer_tests() {
    const std::uint16_t broker_port = free_tcp_port();
    std::thread broker_thread([](std::uint16_t port) {
        try {
            BrokerConfig broker;
            broker.bind = "127.0.0.1";
            broker.port = port;
            broker.plain = true;
            broker.run_seconds = 240;
            run_broker(broker);
        } catch (const std::exception &e) {
            std::cerr << "transfer test broker: " << e.what() << '\n';
        }
    }, broker_port);
    broker_thread.detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    // --- T1: full transfer (several chunks), host-stream forwarding, empty file ---
    {
        PairState state;
        const auto dir = scratch_dir("t1");
        const auto src_dir = dir / "src";
        const auto dst_dir = dir / "dst";
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(dst_dir);
        write_pattern_file(src_dir / "payload.bin", 300000, 3);
        Pair pair = make_pair("xfer-1", broker_port, dst_dir, 65536, state);
        const std::uint64_t tid = pair.offer_tm->send_file((src_dir / "payload.bin").string());
        check(tid != 0, "send_file returned 0");
        check(wait_until([&] { return state.recv_completed.load() == 1; }, 60),
              "receiver did not complete transfer");
        check(wait_until([&] { return state.send_completed.load() == 1; }, 15),
              "sender did not complete transfer");
        check(read_all(dst_dir / "payload.bin") == read_all(src_dir / "payload.bin"),
              "transferred file content mismatch");
        check(!std::filesystem::exists(dst_dir / "payload.bin.np2p.part"), "part file left behind");
        check(!std::filesystem::exists(dst_dir / "payload.bin.np2p.state"), "state file left behind");
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            check(state.offer_total == 300000, "offer total mismatch");
            check(state.offer_chunks == 5, "offer chunk count mismatch"); // ceil(300000/65536)
            check(state.offer_resume == 0, "fresh transfer reported resume bytes");
            check(state.recv_done_sha.size() == 64, "completion sha missing");
        }
        // Raw host stream still flows through the transfer sniffing layer.
        check(pair.offer->stream_write(77, Bytes{'h', 'o', 's', 't', '-', 'd', 'a', 't', 'a'}),
              "host stream_write rejected");
        check(pair.offer->stream_close(77), "host stream_close rejected");
        check(wait_until(
                  [&] {
                      std::lock_guard<std::mutex> lock(state.mutex);
                      return state.host_bytes == "host-data" && state.host_eof;
                  },
                  10),
              "host stream was not forwarded");
        // Empty file completes immediately on both sides.
        write_pattern_file(src_dir / "empty.bin", 0, 0);
        check(pair.offer_tm->send_file((src_dir / "empty.bin").string()) != 0, "empty send_file failed");
        check(wait_until([&] { return state.recv_completed.load() == 2; }, 15),
              "empty file did not complete on receiver");
        check(wait_until([&] { return state.send_completed.load() == 2; }, 15),
              "empty file did not complete on sender");
        check(std::filesystem::exists(dst_dir / "empty.bin") &&
                  std::filesystem::file_size(dst_dir / "empty.bin") == 0,
              "empty file wrong on receiver");
        teardown(pair);
    }

    // A CANCEL can reach the network thread while the writer is still in on_offer.
    {
        PairState state;
        const auto dir = scratch_dir("early-cancel");
        const auto source = dir / "early.bin";
        write_pattern_file(source, 65536, 12);
        Pair pair = make_pair("early-cancel", broker_port, dir / "dst", 16384, state);
        state.hold_offer = true;
        const auto tid = pair.offer_tm->send_file(source.string());
        check(tid && wait_until(
                         [&] {
                             std::lock_guard<std::mutex> lock(state.mutex);
                             return state.offer_total == 65536;
                         },
                         10),
              "receiver did not enter on_offer");
        pair.offer_tm->cancel(tid);
        // Let the network thread drain the cancel before releasing the writer.
        check(pair.offer->stream_write(77, Bytes{'o', 'k'}) && pair.offer->stream_close(77),
              "early-cancel marker failed");
        check(wait_until(
                  [&] {
                      std::lock_guard<std::mutex> lock(state.mutex);
                      return state.host_eof;
                  },
                  5),
              "network thread stalled during on_offer");
        state.hold_offer = false;
        check(wait_until([&] { return state.recv_errors == 1; }, 5), "early cancellation was lost");
        check(state.recv_completed == 0, "cancelled transfer completed");
        check(pair.offer_tm->send_file(source.string()) == tid, "same-file retry did not start");
        check(wait_until([&] { return state.recv_completed == 1 && state.send_completed == 1; }, 15),
              "early cancellation blocked the same-file retry");
        check(state.recv_errors == 1 && read_all(dir / "dst" / "early.bin") == read_all(source),
              "same-file retry was affected by stale cancellation");
        teardown(pair);
    }

    // --- T2: interrupt after the first verified chunk, then resume in a fresh pair ---
    {
        PairState state;
        const auto dir = scratch_dir("t2");
        const auto src_dir = dir / "src";
        const auto dst_dir = dir / "dst";
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(dst_dir);
        write_pattern_file(src_dir / "big.bin", 8 * 16384, 41); // exactly 8 chunks of 16 KiB
        {
            Pair pair = make_pair("xfer-2", broker_port, dst_dir, 16384, state,
                                  /*cancel_after_first_progress=*/true);
            state.cancel_target.store(pair.answer_tm.get());
            check(pair.offer_tm->send_file((src_dir / "big.bin").string()) != 0, "resume send_file failed");
            check(wait_until([&] { return state.send_errors.load() >= 1; }, 30),
                  "sender was not told about the cancellation");
            teardown(pair);
        }
        const auto part = dst_dir / "big.bin.np2p.part";
        const auto state_file = dst_dir / "big.bin.np2p.state";
        check(std::filesystem::exists(part) && std::filesystem::exists(state_file),
              "resume artifacts missing after interruption");
        check(std::filesystem::file_size(part) == 8 * 16384, "part file not pre-sized");
        {
            PairState interrupted;
            Pair pair = make_pair("xfer-2-check", broker_port, dst_dir, 16384, interrupted);
            interrupted.cancel_target = pair.answer_tm.get();
            check(pair.offer_tm->send_file((src_dir / "big.bin").string()) != 0,
                  "interrupted resume failed to start");
            check(wait_until([&] { return interrupted.send_errors.load() == 1; }, 15),
                  "verifying a partial file did not respond to cancellation");
            teardown(pair);
            check(interrupted.offer_total == 0 && interrupted.recv_completed == 0 &&
                      interrupted.resumed_checked == 0 && std::filesystem::exists(state_file),
                  "cancelled verification accepted the offer or lost resume state");
        }
        state.cancel_target = nullptr;
        state.send_errors = 0;
        state.recv_errors = 0;
        {
            Pair pair = make_pair("xfer-3", broker_port, dst_dir, 16384, state);
            check(pair.offer_tm->send_file((src_dir / "big.bin").string()) != 0, "resumed send_file failed");
            check(wait_until([&] { return state.recv_completed.load() >= 1; }, 60),
                  "resumed transfer did not complete on receiver");
            check(wait_until([&] { return state.send_completed.load() >= 1; }, 15),
                  "resumed transfer did not complete on sender");
            teardown(pair);
        }
        check(read_all(dst_dir / "big.bin") == read_all(src_dir / "big.bin"),
              "resumed file content mismatch");
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            check(state.offer_resume >= 16384, "resume did not report already-verified bytes");
            check(state.offer_resume < 8 * 16384, "resume claimed the whole file was already present");
            check(state.resumed_checked == state.offer_resume && state.final_checked == 8 * 16384,
                  "wrong partial or final verification progress");
        }
    }

    // --- T3: C ABI transfer over two engines (hot-attached after start) ---
    {
        const auto dir = scratch_dir("t3");
        const auto src_dir = dir / "src";
        const auto dst_dir = dir / "dst";
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(dst_dir);
        write_pattern_file(src_dir / "capi.bin", 200000, 7);

        struct CapiState {
            std::atomic<int> completed{0};
            std::atomic<int> errors{0};
            std::atomic<int> pauses{0};
            std::atomic<int> checks{0};
            std::mutex mutex;
            std::string done_path;
        };
        CapiState send_state, recv_state;
        const std::string psk_hex(64, 'a');
        auto make_engine = [&](bool offer) {
            np2p_config_t cfg{};
            cfg.signal_host = "127.0.0.1";
            cfg.signal_port = broker_port;
            cfg.signal_plain = 1;
            cfg.room = "xfer-capi";
            cfg.offer = offer ? 1 : 0;
            cfg.psk_hex = psk_hex.c_str();
            cfg.connect_timeout_seconds = 30;
            np2p_engine_t *engine = np2p_engine_create(&cfg);
            check(engine != nullptr, "C ABI engine create failed");
            check(np2p_engine_start(engine) == 0, "C ABI engine start failed");
            return engine;
        };
        np2p_engine_t *offer = make_engine(true);
        np2p_engine_t *answer = make_engine(false);
        check(wait_until([&] { return np2p_connected(offer) && np2p_connected(answer); }, 15),
              "C ABI engines did not connect");

        np2p_transfer_config_t ocfg{};
        ocfg.chunk_size = 65536;
        ocfg.on_complete = [](void *user, std::uint64_t, const char *path, const char *) {
            auto *st = static_cast<CapiState *>(user);
            {
                std::lock_guard<std::mutex> lock(st->mutex);
                st->done_path = path;
            }
            ++st->completed;
        };
        ocfg.on_error = [](void *user, std::uint64_t, const char *) {
            ++static_cast<CapiState *>(user)->errors;
        };
        ocfg.user = &send_state;
        np2p_transfer_t *offer_xfer = np2p_transfer_create(offer, &ocfg);
        check(offer_xfer != nullptr, "C ABI offer transfer create failed");

        np2p_transfer_config_t acfg{};
        const std::string dst_save = dst_dir.string(); // must outlive create (C ABI copies during the call)
        acfg.save_dir = dst_save.c_str();
        acfg.chunk_size = 65536;
        acfg.on_complete = ocfg.on_complete;
        acfg.on_error = ocfg.on_error;
        acfg.user = &recv_state;
        np2p_transfer_t *answer_xfer = np2p_transfer_create_with_events(
            answer, &acfg, [](void *user, std::uint64_t, int paused) {
                auto &events = static_cast<CapiState *>(user)->pauses;
                if ((events == 0 && paused) || (events == 1 && !paused))
                    ++events;
            },
            [](void *user, std::uint64_t tid, const char *name, int resuming,
               std::uint64_t done, std::uint64_t total) {
                if (tid && *name && !resuming && done == total && total == 200000)
                    ++static_cast<CapiState *>(user)->checks;
            });
        check(answer_xfer != nullptr, "C ABI answer transfer create failed");
        // A second manager on the same engine must be refused.
        check(np2p_transfer_create(answer, &acfg) == nullptr, "duplicate C ABI transfer accepted");

        check(np2p_transfer_send_file(offer_xfer, (src_dir / "capi.bin").string().c_str()) != 0,
              "C ABI send_file failed");
        check(wait_until([&] { return recv_state.completed.load() == 1; }, 60),
              "C ABI receiver did not complete");
        check(wait_until([&] { return send_state.completed.load() == 1; }, 15),
              "C ABI sender did not complete");
        {
            const Bytes got = read_all(dst_dir / "capi.bin");
            const Bytes want = read_all(src_dir / "capi.bin");
            if (got != want) {
                std::size_t pos = 0;
                while (pos < got.size() && pos < want.size() && got[pos] == want[pos])
                    ++pos;
                throw std::runtime_error("C ABI transferred content mismatch: got=" +
                                         std::to_string(got.size()) + " want=" + std::to_string(want.size()) +
                                         " first_diff=" + std::to_string(pos) + " part_exists=" +
                                         (std::filesystem::exists(dst_dir / "capi.bin.np2p.part") ? "1" : "0") +
                                         " state_exists=" +
                                         (std::filesystem::exists(dst_dir / "capi.bin.np2p.state") ? "1" : "0") +
                                         " final_exists=" +
                                         (std::filesystem::exists(dst_dir / "capi.bin") ? "1" : "0") +
                                         " send_done_path=[" + send_state.done_path + "] recv_done_path=[" +
                                         recv_state.done_path + "]");
            }
        }
        const auto source = (src_dir / "capi.bin").string();
        check(!np2p_transfer_prepare(offer_xfer, source.c_str(), [](void *) { return 1; }, nullptr),
              "cancelled manifest returned a file");
        auto *prepared = np2p_transfer_prepare(offer_xfer, source.c_str(), nullptr, nullptr);
        check(prepared != nullptr, "C ABI prepare failed");
        np2p_prepared_file_destroy(prepared);

        // A host can stop after any chunk without owning a transfer manager.
        std::uint64_t processed = 0, total = 0;
        auto *work = np2p_file_preparation_create(source.c_str(), 65536);
        check(work && np2p_file_preparation_step(work, &processed, &total, &prepared) == 0 &&
                  processed == 65536 && total == 200000 && !prepared,
              "incremental preparation did not yield after one chunk");
        np2p_file_preparation_destroy(work);
        work = np2p_file_preparation_create(source.c_str(), 65536);
        for (std::uint64_t expected : {65536, 131072, 196608, 200000}) {
            const int status = np2p_file_preparation_step(work, &processed, &total, &prepared);
            check(status == (expected == total ? 1 : 0) && processed == expected && total == 200000 &&
                      (prepared != nullptr) == (status == 1),
                  "wrong preparation progress/result");
        }
        np2p_file_preparation_destroy(work);
        const auto tid = np2p_transfer_send_prepared(offer_xfer, prepared, "prepared.bin");
        check(tid != 0, "C ABI send prepared failed");
        check(np2p_transfer_set_paused(offer_xfer, tid, 1) == 1, "could not pause");
        check(wait_until([&] { return recv_state.pauses == 1; }, 10), "receiver did not see pause");
        check(recv_state.completed == 1 && send_state.completed == 1, "paused file completed");
        check(np2p_transfer_set_paused(offer_xfer, tid, 0) == 1, "could not resume");
        check(wait_until([&] { return recv_state.pauses == 2; }, 10), "receiver did not see resume");
        check(wait_until([&] { return recv_state.completed == 2 && send_state.completed == 2; }, 30),
              "prepared transfer timed out");
        check(read_all(dst_dir / "prepared.bin") == read_all(source), "prepared payload mismatch");
        check(recv_state.checks == 2, "missing C ABI final verification callbacks");
        const auto modified = std::filesystem::last_write_time(source);
        work = np2p_file_preparation_create(source.c_str(), 65536);
        np2p_prepared_file_t *changed = nullptr;
        check(np2p_file_preparation_step(work, &processed, &total, &changed) == 0,
              "failed to start stale file test");
        std::filesystem::last_write_time(source, modified - std::chrono::seconds(30));
        int result;
        do {
            result = np2p_file_preparation_step(work, &processed, &total, &changed);
        } while (result == 0);
        check(result == -1 && !changed, "a file changed during preparation produced a manifest");
        np2p_file_preparation_destroy(work);
        check(np2p_transfer_send_prepared(offer_xfer, prepared, "stale.bin") == 0,
              "changed file reused a stale manifest");
        np2p_prepared_file_destroy(prepared);
        const auto empty = (src_dir / "empty.bin").string();
        write_pattern_file(empty, 0, 0);
        work = np2p_file_preparation_create(empty.c_str(), 0);
        check(work && np2p_file_preparation_step(work, &processed, &total, &prepared) == 1 &&
                  processed == 0 && total == 0 && prepared,
              "empty file must produce one complete manifest");
        np2p_file_preparation_destroy(work);
        np2p_prepared_file_destroy(prepared);
        np2p_transfer_destroy(offer_xfer);
        np2p_transfer_destroy(answer_xfer);
        np2p_engine_destroy(offer);
        np2p_engine_destroy(answer);
    }

    // --- T4: re-sending identical file content + empty file twice + QUIC active check ---
    {
        PairState state;
        const auto dir = scratch_dir("t4");
        const auto src_dir = dir / "src";
        const auto dst_dir = dir / "dst";
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(dst_dir);
        write_pattern_file(src_dir / "same.bin", 120000, 19);
        Pair pair = make_pair("xfer-4", broker_port, dst_dir, 32768, state);
        check(wait_until([&] { return pair.offer->diagnostics().data_plane == "quic-v1"; }, 10),
              "QUIC data plane did not activate on Auto pair");
        // Send same file twice sequentially (same tid): must not terminate on thread reuse
        // and must overwrite the existing destination cleanly.
        for (int round = 1; round <= 2; ++round) {
            check(pair.offer_tm->send_file((src_dir / "same.bin").string()) != 0,
                  "repeat send_file failed");
            check(wait_until([&] { return state.recv_completed.load() == round; }, 30),
                  "repeat transfer did not complete on receiver");
            check(wait_until([&] { return state.send_completed.load() == round; }, 15),
                  "repeat transfer did not complete on sender");
            check(read_all(dst_dir / "same.bin") == read_all(src_dir / "same.bin"),
                  "repeat transferred file content mismatch");
        }
        teardown(pair);
    }

    // --- T5: chunk_size larger than session stream_queue_limit_bytes (sliced writes, no deadlock) ---
    {
        PairState state;
        const auto dir = scratch_dir("t5");
        const auto src_dir = dir / "src";
        const auto dst_dir = dir / "dst";
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(dst_dir);
        write_pattern_file(src_dir / "chunked.bin", 600000, 77);

        auto ocfg_s = broker_config("xfer-5", true, broker_port);
        auto acfg_s = broker_config("xfer-5", false, broker_port);
        ocfg_s.stream_queue_limit_bytes = 256u * 1024; // smaller than 512 KiB chunk_size below
        Session offer{ocfg_s, SessionCallbacks{}};
        Session answer{acfg_s, SessionCallbacks{}};

        TransferConfig ocfg;
        ocfg.chunk_size = 512u * 1024;
        TransferCallbacks ocb;
        ocb.on_complete = [&](std::uint64_t, const std::string &, const std::string &) {
            ++state.send_completed;
        };
        ocb.on_error = [&](std::uint64_t, const std::string &) { ++state.send_errors; };

        TransferConfig acfg;
        acfg.save_dir = dst_dir.string();
        acfg.chunk_size = 512u * 1024;
        TransferCallbacks acb;
        acb.on_complete = [&](std::uint64_t, const std::string &, const std::string &) {
            ++state.recv_completed;
        };
        acb.on_error = [&](std::uint64_t, const std::string &) { ++state.recv_errors; };

        TransferManager offer_tm(offer, ocfg, std::move(ocb));
        TransferManager answer_tm(answer, acfg, std::move(acb));
        offer.start();
        answer.start();
        check(wait_until([&] { return offer.connected() && answer.connected(); }, 15),
              "T5 sessions did not connect");
        check(offer_tm.send_file((src_dir / "chunked.bin").string()) != 0, "T5 send_file failed");
        check(wait_until([&] { return state.recv_completed.load() == 1; }, 45),
              "T5 large-chunk transfer did not complete on receiver");
        check(wait_until([&] { return state.send_completed.load() == 1; }, 15),
              "T5 large-chunk transfer did not complete on sender");
        check(read_all(dst_dir / "chunked.bin") == read_all(src_dir / "chunked.bin"),
              "T5 content mismatch");
        offer.stop();
        answer.stop();
    }

    // --- T6: C ABI engine-before-transfer teardown does not UAF ---
    {
        const std::string psk_hex(64, 'b');
        np2p_config_t cfg{};
        cfg.signal_host = "127.0.0.1";
        cfg.signal_port = broker_port;
        cfg.signal_plain = 1;
        cfg.room = "xfer-teardown";
        cfg.offer = 1;
        cfg.psk_hex = psk_hex.c_str();
        np2p_engine_t *engine = np2p_engine_create(&cfg);
        check(engine != nullptr, "T6 engine create failed");
        np2p_transfer_config_t tcfg{};
        np2p_transfer_t *xfer = np2p_transfer_create(engine, &tcfg);
        check(xfer != nullptr, "T6 transfer create failed");
        // Reverse destruction order: engine first, then transfer handle.
        np2p_engine_destroy(engine);
        check(np2p_transfer_cancel(xfer, 1) == -1, "T6 cancel on detached transfer succeeded");
        check(np2p_transfer_set_paused(xfer, 1, 1) == -1, "T6 pause on detached transfer succeeded");
        np2p_transfer_destroy(xfer);
    }

    std::cout << "{\"suite\":\"transfer\",\"status\":\"PASS\",\"checks\":" << checks << "}" << std::endl;
    return 0;
}
