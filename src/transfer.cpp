#include "p2p/transfer.hpp"

#include "p2p/wire.hpp"
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace p2p {
namespace {
using Clock = std::chrono::steady_clock;
using Hash = std::array<std::uint8_t, 32>;

void put_u64(Bytes &out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>(value >> shift));
}
void put_u32_value(Bytes &out, std::uint32_t value) { put_u32(out, value); }
void put_u32_at(std::uint8_t *p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value >> 24);
    p[1] = static_cast<std::uint8_t>(value >> 16);
    p[2] = static_cast<std::uint8_t>(value >> 8);
    p[3] = static_cast<std::uint8_t>(value);
}

struct Reader {
    const std::uint8_t *data;
    std::size_t size;
    std::size_t pos = 0;
    void need(std::size_t n) const {
        if (n > size - pos)
            throw std::runtime_error("truncated transfer frame");
    }
    std::uint8_t u8() {
        need(1);
        return data[pos++];
    }
    std::uint16_t u16() {
        need(2);
        const std::uint16_t v = static_cast<std::uint16_t>((data[pos] << 8) | data[pos + 1]);
        pos += 2;
        return v;
    }
    std::uint32_t u32() {
        need(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i)
            v = (v << 8) | data[pos++];
        return v;
    }
    std::uint64_t u64() {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v = (v << 8) | data[pos++];
        return v;
    }
    Bytes bytes(std::size_t n) {
        need(n);
        Bytes out(data + pos, data + pos + n);
        pos += n;
        return out;
    }
    Hash hash() {
        need(32);
        Hash out{};
        std::copy_n(data + pos, 32, out.begin());
        pos += 32;
        return out;
    }
    void done() const {
        if (pos != size)
            throw std::runtime_error("trailing transfer frame bytes");
    }
};

struct Sha256 {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    Sha256() {
        if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("SHA-256 init failed");
    }
    ~Sha256() { EVP_MD_CTX_free(ctx); }
    Sha256(const Sha256 &) = delete;
    Sha256 &operator=(const Sha256 &) = delete;
    void update(const void *data, std::size_t len) {
        if (len && EVP_DigestUpdate(ctx, data, len) != 1)
            throw std::runtime_error("SHA-256 update failed");
    }
    Hash finish() {
        Hash out{};
        unsigned int size = 0;
        if (EVP_DigestFinal_ex(ctx, out.data(), &size) != 1 || size != out.size())
            throw std::runtime_error("SHA-256 finish failed");
        return out;
    }
};

Hash sha256_of(const void *data, std::size_t len) {
    Sha256 hasher;
    hasher.update(data, len);
    return hasher.finish();
}

std::string to_hex(const Hash &hash) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const std::uint8_t byte : hash) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 15]);
    }
    return out;
}

std::uint64_t hash_first_u64(const Hash &hash) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i)
        value = (value << 8) | hash[static_cast<std::size_t>(i)];
    return value;
}

Hash merkle_root(std::vector<Hash> level) {
    if (level.empty())
        return sha256_of("", 0);
    while (level.size() > 1) {
        std::vector<Hash> next;
        for (std::size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 >= level.size()) {
                next.push_back(level[i]);
            } else {
                Sha256 hasher;
                hasher.update(level[i].data(), level[i].size());
                hasher.update(level[i + 1].data(), level[i + 1].size());
                next.push_back(hasher.finish());
            }
        }
        level = std::move(next);
    }
    return level.front();
}

bool bitmap_get(const std::vector<std::uint8_t> &bitmap, std::uint64_t index) {
    const std::size_t byte = static_cast<std::size_t>(index / 8);
    return byte < bitmap.size() && (bitmap[byte] >> (index % 8)) & 1u;
}
void bitmap_set(std::vector<std::uint8_t> &bitmap, std::uint64_t index) {
    bitmap[static_cast<std::size_t>(index / 8)] |=
        static_cast<std::uint8_t>(1u << (index % 8));
}

std::string sanitize_name(const std::string &name) {
    const auto sep = name.find_last_of("/\\");
    const std::string base = sep == std::string::npos ? name : name.substr(sep + 1);
    if (base.empty() || base == "." || base == "..")
        return {};
    for (const unsigned char c : base)
        if (c < 0x20 || c == ':' || c == '/' || c == '\\')
            return {};
    return base;
}

constexpr char kChunkMagic[4] = {'N', 'P', 'C', '1'};
constexpr std::size_t kChunkHeaderSize = 4 + 8 + 8 + 4 + 32;
constexpr std::uint32_t kMaxChunkSize = 16u * 1024 * 1024;

} // namespace

struct PreparedFile {
    std::filesystem::path path;
    std::filesystem::file_time_type modified;
    std::uint64_t total = 0;
    std::uint32_t chunk_size = 0;
    std::vector<Hash> hashes;
    Hash root{}, full_sha{};

    bool unchanged() const {
        std::error_code ec;
        return std::filesystem::file_size(path, ec) == total && !ec &&
               std::filesystem::last_write_time(path, ec) == modified && !ec;
    }
};

struct FilePreparation::Impl {
    std::shared_ptr<PreparedFile> source = std::make_shared<PreparedFile>();
    std::ifstream file;
    Sha256 full;
    Bytes buffer;
};

FilePreparation::FilePreparation(const std::string &path, std::uint32_t chunk_size)
    : impl_(std::make_unique<Impl>()) {
    if (!chunk_size || chunk_size > kMaxChunkSize)
        throw std::invalid_argument("invalid chunk size");

    auto &source = *impl_->source;
    source.path = std::filesystem::u8path(path);
    source.chunk_size = chunk_size;
    std::error_code ec;
    source.modified = std::filesystem::last_write_time(source.path, ec);
    impl_->file.open(source.path, std::ios::binary);
    if (ec || !impl_->file)
        throw std::runtime_error("cannot open source file: " + path);
    source.total = total_ = std::filesystem::file_size(source.path, ec);
    if (ec)
        throw std::runtime_error("cannot determine source file size: " + path);
    impl_->buffer.resize(static_cast<std::size_t>(std::min<std::uint64_t>(total_, chunk_size)));
}

FilePreparation::~FilePreparation() = default;

std::shared_ptr<const PreparedFile> FilePreparation::step() {
    auto &work = *impl_;
    if (!work.source)
        throw std::logic_error("file preparation already finished");
    auto &source = *work.source;
    if (processed_ < total_) {
        const auto length = static_cast<std::size_t>(
            std::min<std::uint64_t>(source.chunk_size, total_ - processed_));
        if (!work.file.read(reinterpret_cast<char *>(work.buffer.data()), static_cast<std::streamsize>(length)))
            throw std::runtime_error("cannot read source file");
        work.full.update(work.buffer.data(), length);
        source.hashes.push_back(sha256_of(work.buffer.data(), length));
        processed_ += length;
        if (processed_ < total_)
            return {};
    }
    if (!source.unchanged())
        throw std::runtime_error("source file changed during hashing");
    source.full_sha = work.full.finish();
    source.root = merkle_root(source.hashes);
    return std::move(work.source);
}

struct TransferManager::Impl {
    Session &session;
    TransferConfig config;
    TransferCallbacks cb;
    std::atomic<bool> stopping{false};
    std::atomic<std::uint32_t> next_app_stream_{1};

    std::uint64_t transfer_id(const Hash &content, const std::string &name) const {
        auto digest = content;
        if (config.named_transfer_ids) {
            Sha256 hash;
            hash.update(content.data(), content.size());
            hash.update(name.data(), name.size());
            digest = hash.finish();
        }
        const auto tid = hash_first_u64(digest);
        return tid ? tid : 1; // 0 is reserved as the error sentinel
    }

    struct SendTransfer {
        std::uint64_t tid = 0;
        std::shared_ptr<const PreparedFile> file;
        std::vector<std::uint8_t> have_bitmap;
        bool resume_received = false;
        bool paused = false;
        bool done = false;
        bool failed = false;
        std::atomic<bool> cancelled{false};
        bool reported = false;
        std::set<std::uint64_t> nacks;
        std::mutex mutex;
        std::condition_variable cv;
        // progress speed tracking (guarded by mutex)
        Clock::time_point last_progress_time{};
        std::uint64_t last_progress_bytes = 0;
        double speed_bps = 0;
    };
    struct RecvTransfer {
        std::uint64_t tid = 0;
        std::string name;
        std::uint64_t total = 0;
        std::uint32_t chunk_size = 0;
        std::uint64_t chunk_count = 0;
        std::vector<Hash> chunk_hashes;
        Hash root{};
        std::filesystem::path part_path;
        std::filesystem::path state_path;
        std::filesystem::path final_path;
        std::ofstream part; // writer only, released with this transfer on cancel
        std::vector<std::uint8_t> bitmap;
        std::uint64_t verified_bytes = 0;
        std::atomic<bool> cancelled{false};
        Clock::time_point last_progress_time{};
        std::uint64_t last_progress_bytes = 0;
        double speed_bps = 0;
    };
    struct RecvOffer {
        std::uint64_t tid = 0;
        std::uint64_t total = 0;
        std::uint32_t chunk_size = 0;
        std::uint64_t chunk_count = 0;
        Hash root{};
        std::string name;
        std::vector<Hash> chunk_hashes;
    };
    struct WriteJob {
        enum class Kind { Offer, Chunk, Cancel } kind = Kind::Chunk;
        RecvOffer offer;
        std::uint64_t tid = 0;
        std::uint64_t chunk_index = 0;
        Bytes data;
    };
    struct SenderThreadEntry {
        std::shared_ptr<std::atomic<bool>> finished = std::make_shared<std::atomic<bool>>(false);
        std::thread thread;
    };
    struct InStream {
        enum class Mode { Undecided, Host, Transfer, Drop } mode = Mode::Undecided;
        std::vector<std::uint8_t> header; // sniff/header accumulation (<=56B)
        std::uint64_t tid = 0;
        std::uint64_t chunk_index = 0;
        std::uint32_t data_len = 0;
        Hash chunk_hash{};
        Bytes buffer;
    };

    std::mutex mutex;
    std::map<std::uint64_t, std::shared_ptr<SendTransfer>> sends;
    std::map<std::uint64_t, std::shared_ptr<RecvTransfer>> receives;
    // The single writer checks a partial file before accepting the offer.
    // It must be cancellable, but cannot receive chunks until accepted.
    std::shared_ptr<RecvTransfer> checking;
    std::map<std::uint32_t, InStream> instreams; // session worker thread only
    Bytes ctrl_rx;                                // session worker thread only
    std::vector<SenderThreadEntry> sender_threads; // guarded by mutex; completed entries reaped on send_file

    std::thread writer_thread;
    std::deque<WriteJob> write_queue;
    std::uint64_t write_queue_bytes = 0; // guarded by write_mutex
    std::mutex write_mutex;
    std::condition_variable write_cv;
    std::condition_variable write_space_cv;

    // Lifetime guard for the Session callbacks installed below: the Session
    // may invoke them on its worker/QUIC thread while this manager is being
    // destroyed on another thread. The guard mutex is held for the whole
    // handler call and ~Impl flips `callback_alive` under the same mutex, so
    // a handler either runs to completion before teardown or never touches
    // `this`. The shared_ptrs keep the guard alive if a copied std::function
    // outlives the manager inside the Session.
    std::shared_ptr<std::mutex> callback_mutex = std::make_shared<std::mutex>();
    std::shared_ptr<std::atomic<bool>> callback_alive = std::make_shared<std::atomic<bool>>(true);

    Impl(Session &session_ref, TransferConfig cfg, TransferCallbacks callbacks)
        : session(session_ref), config(std::move(cfg)), cb(std::move(callbacks)) {
        SessionCallbacks wrapped;
        wrapped.on_stream_data = [this, guard = callback_mutex, alive = callback_alive](std::uint32_t id,
                                                                                         const Bytes &data) {
            std::lock_guard<std::mutex> lock(*guard);
            if (alive->load())
                handle_stream_data(id, data);
        };
        wrapped.on_stream_eof = [this, guard = callback_mutex, alive = callback_alive](std::uint32_t id) {
            std::lock_guard<std::mutex> lock(*guard);
            if (alive->load())
                handle_stream_eof(id);
        };
        if (!session.set_stream_callbacks(std::move(wrapped)))
            throw std::runtime_error("failed to install transfer stream callbacks");
        writer_thread = std::thread([this] { writer_loop(); });
    }
    ~Impl() {
        // Wake a handler blocked on the bounded write queue first: it holds
        // callback_mutex while waiting, so stopping must be signaled before
        // acquiring that mutex below.
        stopping = true;
        write_space_cv.notify_all();
        write_cv.notify_all();
        session.disable_stream_callbacks();
        {
            std::lock_guard<std::mutex> lock(*callback_mutex);
            callback_alive->store(false);
        }
        {
            std::vector<std::shared_ptr<SendTransfer>> pending_sends;
            {
                std::lock_guard<std::mutex> lock(mutex);
                for (auto &[tid, send] : sends)
                    pending_sends.push_back(send);
            }
            for (const auto &send : pending_sends) {
                std::lock_guard<std::mutex> lock(send->mutex);
                send->cancelled = true;
                send->cv.notify_all();
            }
        }
        write_cv.notify_all();
        write_space_cv.notify_all();
        if (writer_thread.joinable())
            writer_thread.join();
        std::vector<SenderThreadEntry> threads;
        {
            std::lock_guard<std::mutex> lock(mutex);
            threads.swap(sender_threads);
        }
        for (auto &entry : threads)
            if (entry.thread.joinable())
                entry.thread.join();
    }

    void reap_finished_senders() {
        std::vector<std::thread> to_join;
        {
            std::lock_guard<std::mutex> lock(mutex);
            for (auto it = sender_threads.begin(); it != sender_threads.end();) {
                if (it->finished->load()) {
                    to_join.push_back(std::move(it->thread));
                    it = sender_threads.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto &t : to_join)
            if (t.joinable())
                t.join();
    }

    // ---------- control channel ----------
    void send_control(std::uint8_t type, const Bytes &payload) {
        Bytes frame;
        put_u32(frame, static_cast<std::uint32_t>(payload.size() + 1));
        frame.push_back(type);
        frame.insert(frame.end(), payload.begin(), payload.end());
        (void)session.stream_write(0, frame);
    }

    void send_pause(const SendTransfer &send) {
        Bytes payload;
        put_u64(payload, send.tid);
        payload.push_back(send.paused ? 1 : 0);
        send_control(8, payload);
    }

    void handle_stream_data(std::uint32_t stream_id, const Bytes &data) {
        if (stream_id == 0) {
            ctrl_rx.insert(ctrl_rx.end(), data.begin(), data.end());
            if (ctrl_rx.size() > 136u * 1024 * 1024)
                ctrl_rx.clear(); // peer violated the frame cap; resync
            parse_control();
            return;
        }
        InStream &in = instreams[stream_id];
        std::size_t off = 0;
        if (in.mode == InStream::Mode::Undecided) {
            while (off < data.size() && in.header.size() < kChunkHeaderSize) {
                const std::size_t hs = in.header.size();
                if (hs < 4 && data[off] != static_cast<std::uint8_t>(kChunkMagic[hs])) {
                    in.mode = InStream::Mode::Host;
                    if (config.host_on_stream_data)
                        config.host_on_stream_data(stream_id, Bytes(in.header.begin(), in.header.end()));
                    in.header.clear();
                    break;
                }
                in.header.push_back(data[off++]);
            }
            if (in.mode == InStream::Mode::Undecided) {
                if (in.header.size() < kChunkHeaderSize)
                    return;
                if (in.header.size() >= 4 &&
                    std::memcmp(in.header.data(), kChunkMagic, 4) != 0) {
                    in.mode = InStream::Mode::Host;
                    if (config.host_on_stream_data)
                        config.host_on_stream_data(stream_id, in.header);
                    in.header.clear();
                } else {
                    try {
                        Reader r{in.header.data(), in.header.size()};
                        (void)r.bytes(4);
                        in.tid = r.u64();
                        in.chunk_index = r.u64();
                        in.data_len = r.u32();
                        in.chunk_hash = r.hash();
                    } catch (...) {
                        in.mode = InStream::Mode::Drop;
                        return;
                    }
                    if (in.data_len > kMaxChunkSize) {
                        in.mode = InStream::Mode::Drop;
                        return;
                    }
                    in.buffer.reserve(in.data_len);
                    in.mode = InStream::Mode::Transfer;
                }
            }
        }
        if (in.mode == InStream::Mode::Host) {
            if (off < data.size() && config.host_on_stream_data)
                config.host_on_stream_data(stream_id, Bytes(data.begin() + off, data.end()));
            return;
        }
        if (in.mode == InStream::Mode::Transfer && off < data.size()) {
            if (in.buffer.size() + (data.size() - off) > kMaxChunkSize) {
                in.mode = InStream::Mode::Drop;
                return;
            }
            in.buffer.insert(in.buffer.end(), data.begin() + off, data.end());
        }
    }

    void handle_stream_eof(std::uint32_t stream_id) {
        if (stream_id == 0)
            return;
        auto it = instreams.find(stream_id);
        if (it == instreams.end())
            return;
        InStream in = std::move(it->second);
        instreams.erase(it);
        if (in.mode == InStream::Mode::Host || in.mode == InStream::Mode::Undecided) {
            if (!in.header.empty() && config.host_on_stream_data)
                config.host_on_stream_data(stream_id, in.header);
            if (config.host_on_stream_eof)
                config.host_on_stream_eof(stream_id);
            return;
        }
        if (in.mode != InStream::Mode::Transfer)
            return;
        // Verify the complete chunk before it reaches the write queue.
        bool ok = in.buffer.size() == in.data_len &&
                  sha256_of(in.buffer.data(), in.buffer.size()) == in.chunk_hash;
        std::shared_ptr<RecvTransfer> recv;
        {
            std::lock_guard<std::mutex> lock(mutex);
            auto found = receives.find(in.tid);
            if (found != receives.end())
                recv = found->second;
        }
        if (!recv || recv->cancelled)
            return;
        if (ok && in.chunk_index < recv->chunk_hashes.size()) {
            const std::uint64_t expected_offset = in.chunk_index * recv->chunk_size;
            const std::uint64_t expected_len =
                expected_offset < recv->total
                    ? std::min<std::uint64_t>(recv->chunk_size, recv->total - expected_offset)
                    : 0;
            ok = in.data_len == expected_len &&
                 recv->chunk_hashes[static_cast<std::size_t>(in.chunk_index)] == in.chunk_hash;
        } else {
            ok = false;
        }
        if (!ok) {
            Bytes payload;
            put_u64(payload, in.tid);
            put_u64(payload, in.chunk_index);
            send_control(6, payload); // NACK
            return;
        }
        {
            // Bounded queue (64 MiB): wait briefly for disk headroom; if the
            // disk writer is severely behind, NACK this chunk instead of
            // stalling the Session network thread (which must keep pumping
            // QUIC ACKs, ICE consent, and CANCEL frames).
            std::unique_lock<std::mutex> lock(write_mutex);
            constexpr std::uint64_t kMaxWriteQueueBytes = 64ull * 1024 * 1024;
            const bool space_ok = write_space_cv.wait_for(lock, std::chrono::milliseconds(50), [&] {
                return stopping.load() ||
                       write_queue_bytes + in.buffer.size() <= kMaxWriteQueueBytes || write_queue.empty();
            });
            if (stopping.load())
                return;
            if (!space_ok) {
                lock.unlock();
                Bytes payload;
                put_u64(payload, in.tid);
                put_u64(payload, in.chunk_index);
                send_control(6, payload); // NACK: slow-disk backpressure
                return;
            }
            write_queue_bytes += in.buffer.size();
            WriteJob job;
            job.kind = WriteJob::Kind::Chunk;
            job.tid = in.tid;
            job.chunk_index = in.chunk_index;
            job.data = std::move(in.buffer);
            write_queue.push_back(std::move(job));
        }
        write_cv.notify_one();
    }

    void parse_control() {
        for (;;) {
            if (ctrl_rx.size() < 4)
                return;
            const std::uint32_t len = (std::uint32_t(ctrl_rx[0]) << 24) |
                                      (std::uint32_t(ctrl_rx[1]) << 16) |
                                      (std::uint32_t(ctrl_rx[2]) << 8) | ctrl_rx[3];
            if (len == 0 || len > 128u * 1024 * 1024) {
                ctrl_rx.clear();
                return;
            }
            if (ctrl_rx.size() < 4u + len)
                return;
            Bytes frame(ctrl_rx.begin() + 4, ctrl_rx.begin() + 4 + len);
            ctrl_rx.erase(ctrl_rx.begin(), ctrl_rx.begin() + 4 + len);
            try {
                dispatch_control(frame);
            } catch (...) {
                // Malformed control traffic must not kill the session.
            }
        }
    }

    void enqueue_control(WriteJob job) {
        {
            std::lock_guard<std::mutex> lock(write_mutex);
            write_queue.push_back(std::move(job));
        }
        write_cv.notify_one();
    }

    bool cancel_receive(std::uint64_t tid) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            auto it = receives.find(tid);
            if (it != receives.end()) {
                it->second->cancelled = true;
                receives.erase(it);
            } else if (checking && checking->tid == tid) {
                if (checking->cancelled.exchange(true))
                    return true;
            } else {
                return false;
            }
        }
        if (cb.on_error)
            cb.on_error(tid, "transfer cancelled by peer");
        return true;
    }

    void persist_state(const std::shared_ptr<RecvTransfer> &recv) {
        Bytes out{'N', 'P', '2', 'P', 'S', '1'};
        put_u64(out, recv->tid);
        put_u64(out, recv->total);
        put_u32_value(out, recv->chunk_size);
        out.insert(out.end(), recv->root.begin(), recv->root.end());
        out.insert(out.end(), recv->bitmap.begin(), recv->bitmap.end());
        auto tmp_path = recv->state_path;
        tmp_path += ".tmp";
        std::ofstream file(tmp_path, std::ios::binary | std::ios::trunc);
        if (!file)
            return;
        file.write(reinterpret_cast<const char *>(out.data()), static_cast<std::streamsize>(out.size()));
        file.flush();
        file.close();
        std::error_code ec;
        std::filesystem::rename(tmp_path, recv->state_path, ec);
    }

    bool load_state(const std::shared_ptr<RecvTransfer> &recv) {
        std::ifstream file(recv->state_path, std::ios::binary);
        if (!file)
            return false;
        Bytes data((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        try {
            Reader r{data.data(), data.size()};
            const auto magic = r.bytes(6);
            if (std::memcmp(magic.data(), "NP2PS1", 6) != 0)
                return false;
            if (r.u64() != recv->tid || r.u64() != recv->total || r.u32() != recv->chunk_size)
                return false;
            if (r.hash() != recv->root)
                return false;
            const std::size_t expected = static_cast<std::size_t>((recv->chunk_count + 7) / 8);
            auto bitmap = r.bytes(expected);
            r.done();
            recv->bitmap = std::move(bitmap);
            return true;
        } catch (...) {
            return false;
        }
    }

    static double sample_speed(Clock::time_point &last_time, std::uint64_t &last_bytes, double &speed,
                               bool &initialized, std::uint64_t now_bytes) {
        const auto now = Clock::now();
        if (!initialized) {
            initialized = true;
            last_time = now;
            last_bytes = now_bytes;
            return 0;
        }
        const double dt = std::chrono::duration_cast<std::chrono::duration<double>>(now - last_time).count();
        if (dt > 0) {
            const double instant = static_cast<double>(now_bytes - last_bytes) / dt;
            speed = speed == 0 ? instant : speed * 0.7 + instant * 0.3;
            last_time = now;
            last_bytes = now_bytes;
        }
        return speed;
    }

    void report_check(const RecvTransfer &recv, bool resuming, std::uint64_t done,
                      std::uint64_t total, Clock::time_point &next) {
        if (!cb.on_verify)
            return;
        const auto now = Clock::now();
        if (done && done < total && now < next)
            return;
        next = now + std::chrono::milliseconds(120);
        cb.on_verify(recv.tid, recv.name, resuming, done, total);
    }

    void verify_partial(RecvTransfer &recv) {
        const auto length = [&](std::uint64_t i) {
            return static_cast<std::size_t>(
                std::min<std::uint64_t>(recv.chunk_size, recv.total - i * recv.chunk_size));
        };
        std::uint64_t total = 0;
        for (std::uint64_t i = 0; i < recv.chunk_count; ++i)
            if (bitmap_get(recv.bitmap, i))
                total += length(i);
        if (!total)
            return;

        Clock::time_point next;
        report_check(recv, true, 0, total, next);
        std::ifstream part(recv.part_path, std::ios::binary);
        Bytes data(recv.chunk_size);
        std::uint64_t processed = 0;
        for (std::uint64_t i = 0; i < recv.chunk_count; ++i) {
            if (stopping || recv.cancelled)
                return;
            if (!bitmap_get(recv.bitmap, i))
                continue;
            const auto len = length(i);
            part.seekg(static_cast<std::streamoff>(i * recv.chunk_size));
            part.read(reinterpret_cast<char *>(data.data()), static_cast<std::streamsize>(len));
            if (static_cast<std::size_t>(part.gcount()) == len &&
                sha256_of(data.data(), len) == recv.chunk_hashes[static_cast<std::size_t>(i)]) {
                recv.verified_bytes += len;
            } else {
                part.clear();
                recv.bitmap[static_cast<std::size_t>(i / 8)] &= static_cast<std::uint8_t>(~(1u << (i % 8)));
            }
            processed += len;
            report_check(recv, true, processed, total, next);
        }
    }

    void handle_offer(RecvOffer &offer) {
        const std::string name = sanitize_name(offer.name);
        if (name.empty() || config.save_dir.empty()) {
            Bytes payload;
            put_u64(payload, offer.tid);
            send_control(3, payload); // REJECT
            return;
        }
        {
            // Duplicate OFFER for an in-progress transfer: snapshot bitmap under
            // mutex so we never race with writer_loop mutations.
            Bytes bitmap_copy;
            std::uint64_t existing_tid = 0;
            bool found_existing = false;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = receives.find(offer.tid);
                if (it != receives.end()) {
                    existing_tid = it->second->tid;
                    bitmap_copy = it->second->bitmap;
                    found_existing = true;
                }
            }
            if (found_existing) {
                Bytes payload;
                put_u64(payload, existing_tid);
                payload.insert(payload.end(), bitmap_copy.begin(), bitmap_copy.end());
                send_control(2, payload); // RESUME_BITMAP
                return;
            }
        }
        auto recv = std::make_shared<RecvTransfer>();
        recv->tid = offer.tid;
        recv->name = name;
        recv->total = offer.total;
        recv->chunk_size = offer.chunk_size;
        recv->chunk_count = offer.chunk_count;
        recv->chunk_hashes = offer.chunk_hashes;
        recv->root = offer.root;
        recv->bitmap.assign(static_cast<std::size_t>((offer.chunk_count + 7) / 8), 0);
        const auto dir = std::filesystem::u8path(config.save_dir);
        try {
            recv->final_path = dir / std::filesystem::u8path(name);
        } catch (const std::filesystem::filesystem_error &) {
            Bytes payload;
            put_u64(payload, offer.tid);
            send_control(3, payload);
            return;
        }
        recv->part_path = recv->final_path;
        recv->part_path += ".np2p.part";
        recv->state_path = recv->final_path;
        recv->state_path += ".np2p.state";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        bool loaded = load_state(recv);
        if (loaded && !std::filesystem::exists(recv->part_path)) {
            // State without its data file is useless; start over (deferred
            // until after the offer is accepted below).
            loaded = false;
            recv->bitmap.assign(static_cast<std::size_t>((offer.chunk_count + 7) / 8), 0);
        }
        if (loaded) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                checking = recv;
            }
            verify_partial(*recv);
        }
        TransferMeta meta{recv->tid, recv->name, recv->total, recv->chunk_size, recv->chunk_count,
                          to_hex(recv->root), recv->verified_bytes};
        const bool accept = !stopping && !recv->cancelled && (!cb.on_offer || cb.on_offer(meta));
        if (loaded) {
            std::lock_guard<std::mutex> lock(mutex);
            checking.reset();
            if (stopping || recv->cancelled)
                return;
            if (accept)
                receives[recv->tid] = recv;
        }
        if (!accept) {
            Bytes payload;
            put_u64(payload, offer.tid);
            send_control(3, payload);
            return;
        }
        if (!loaded) {
            // Accepted: create/truncate and pre-size the part file now.
            std::ofstream part(recv->part_path, std::ios::binary | std::ios::trunc);
            if (!part) {
                Bytes payload;
                put_u64(payload, offer.tid);
                send_control(3, payload);
                if (cb.on_error)
                    cb.on_error(recv->tid, "cannot create part file");
                return;
            }
            part.close();
            std::filesystem::resize_file(recv->part_path, offer.total, ec);
            if (ec) {
                std::filesystem::remove(recv->part_path, ec);
                Bytes payload;
                put_u64(payload, offer.tid);
                send_control(3, payload);
                if (cb.on_error)
                    cb.on_error(recv->tid, "cannot pre-size part file");
                return;
            }
            std::lock_guard<std::mutex> lock(mutex);
            receives[recv->tid] = recv;
        }
        if (recv->chunk_count == 0) {
            finalize_receive(recv);
            return;
        }
        persist_state(recv);
        Bytes payload;
        put_u64(payload, recv->tid);
        payload.insert(payload.end(), recv->bitmap.begin(), recv->bitmap.end());
        send_control(2, payload); // RESUME_BITMAP
        if (cb.on_progress)
            cb.on_progress(recv->tid, recv->verified_bytes, recv->total, 0);
        if (recv->verified_bytes >= recv->total) {
            // All chunks were already verified on disk (interrupted after the
            // last write, before finalize): finish without new data arriving.
            finalize_receive(recv);
        }
    }

    void finalize_receive(const std::shared_ptr<RecvTransfer> &recv) {
        if (recv->part.is_open())
            recv->part.close();
        bool ok = false;
        Hash full_sha{};
        try {
            Sha256 hasher;
            std::ifstream part(recv->part_path, std::ios::binary);
            std::vector<char> buffer(1 << 20); // heap: writer stacks are small
            Clock::time_point next;
            std::uint64_t processed = 0;
            report_check(*recv, false, 0, recv->total, next);
            while (part) {
                if (stopping || recv->cancelled)
                    return;
                part.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
                const std::streamsize got = part.gcount();
                if (got > 0) {
                    hasher.update(buffer.data(), static_cast<std::size_t>(got));
                    processed += static_cast<std::uint64_t>(got);
                    report_check(*recv, false, processed, recv->total, next);
                }
            }
            if (stopping || recv->cancelled)
                return;
            full_sha = hasher.finish();
            const auto root = merkle_root(recv->chunk_hashes);
            const auto expected_tid = transfer_id(full_sha, recv->name);
            ok = part.eof() && expected_tid == recv->tid && root == recv->root;
        } catch (...) {
            ok = false;
        }
        std::string error_reason = "final integrity verification failed";
        if (ok) {
            std::error_code ec;
            std::filesystem::rename(recv->part_path, recv->final_path, ec);
            if (ec) {
                // On Windows, replacing an existing file can fail; remove and retry once.
                std::error_code rm_ec;
                std::filesystem::remove(recv->final_path, rm_ec);
                ec.clear();
                std::filesystem::rename(recv->part_path, recv->final_path, ec);
            }
            if (ec) {
                ok = false;
                error_reason = "cannot move verified file to final path: " + ec.message();
            } else {
                std::error_code st_ec;
                std::filesystem::remove(recv->state_path, st_ec);
            }
        }
        Bytes done_payload;
        put_u64(done_payload, recv->tid);
        done_payload.push_back(ok ? 1 : 0);
        send_control(5, done_payload);
        {
            std::lock_guard<std::mutex> lock(mutex);
            receives.erase(recv->tid);
        }
        if (ok) {
            if (cb.on_complete)
                cb.on_complete(recv->tid, recv->final_path.u8string(), to_hex(full_sha));
        } else if (cb.on_error) {
            cb.on_error(recv->tid, error_reason);
        }
    }

    void fail_receive_disk(const std::shared_ptr<RecvTransfer> &recv, const std::string &reason) {
        if (recv->part.is_open())
            recv->part.close();
        recv->cancelled = true;
        {
            std::lock_guard<std::mutex> lock(mutex);
            receives.erase(recv->tid);
        }
        Bytes done_payload;
        put_u64(done_payload, recv->tid);
        done_payload.push_back(0);
        send_control(5, done_payload);
        if (cb.on_error)
            cb.on_error(recv->tid, reason);
    }

    void writer_loop() {
        while (!stopping.load()) {
            WriteJob job;
            {
                std::unique_lock<std::mutex> lock(write_mutex);
                write_cv.wait(lock, [&] { return stopping.load() || !write_queue.empty(); });
                if (stopping.load())
                    return;
                job = std::move(write_queue.front());
                write_queue.pop_front();
                if (job.kind == WriteJob::Kind::Chunk)
                    write_queue_bytes -= job.data.size();
            }
            write_space_cv.notify_all();
            if (job.kind == WriteJob::Kind::Offer) {
                handle_offer(job.offer);
                continue;
            }
            if (job.kind == WriteJob::Kind::Cancel) {
                cancel_receive(job.tid);
                continue;
            }
            std::shared_ptr<RecvTransfer> recv;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = receives.find(job.tid);
                if (it != receives.end())
                    recv = it->second;
            }
            if (!recv || recv->cancelled)
                continue;
            std::ofstream &part = recv->part;
            if (!part.is_open())
                part.open(recv->part_path, std::ios::binary | std::ios::in | std::ios::out);
            if (!part) {
                fail_receive_disk(recv, "cannot open part file for writing");
                continue;
            }
            part.seekp(static_cast<std::streamoff>(job.chunk_index * recv->chunk_size));
            part.write(reinterpret_cast<const char *>(job.data.data()),
                       static_cast<std::streamsize>(job.data.size()));
            part.flush();
            if (!part) {
                fail_receive_disk(recv, "disk write failed");
                continue;
            }
            bool finished = false;
            double speed = 0;
            std::uint64_t verified = 0;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (!bitmap_get(recv->bitmap, job.chunk_index)) {
                    bitmap_set(recv->bitmap, job.chunk_index);
                    recv->verified_bytes += job.data.size();
                }
                persist_state(recv);
                verified = recv->verified_bytes;
                bool init = recv->last_progress_time != Clock::time_point{};
                speed = sample_speed(recv->last_progress_time, recv->last_progress_bytes,
                                     recv->speed_bps, init, verified);
                finished = verified >= recv->total && recv->chunk_count > 0;
            }
            if (cb.on_progress)
                cb.on_progress(job.tid, verified, recv->total, speed);
            {
                Bytes payload;
                put_u64(payload, job.tid);
                put_u64(payload, verified);
                send_control(4, payload); // PROGRESS (sender-side reporting)
            }
            if (finished)
                finalize_receive(recv);
        }
    }

    void report_send_error(const std::shared_ptr<SendTransfer> &send, const std::string &message) {
        bool first = false;
        {
            std::lock_guard<std::mutex> lock(send->mutex);
            if (!send->reported) {
                send->reported = true;
                first = true;
            }
        }
        if (first && cb.on_error)
            cb.on_error(send->tid, message);
    }

    void run_sender(std::shared_ptr<SendTransfer> send) {
        {
            std::unique_lock<std::mutex> lock(send->mutex);
            // The peer re-reads and hashes its partial file before sending the
            // bitmap. Budget 32 MiB/s for that pass, capped at five minutes
            // including the usual 30 s response timeout.
            const auto verify_seconds = std::min<std::uint64_t>(270, send->file->total / (32u << 20));
            const bool ready = send->cv.wait_for(lock, std::chrono::seconds(30 + verify_seconds), [&] {
                return send->resume_received || send->done || send->failed || send->cancelled.load() ||
                       stopping.load();
            });
            if (!ready && !send->resume_received && !send->done) {
                lock.unlock();
                report_send_error(send, "timed out waiting for resume bitmap");
                erase_sender(send);
                return;
            }
            if (send->done) {
                // DONE arrived before/without RESUME_BITMAP (empty file, or a
                // fully-resumed transfer): on_complete already fired.
                lock.unlock();
                erase_sender(send);
                return;
            }
            if (send->cancelled.load() || stopping.load()) {
                lock.unlock();
                erase_sender(send);
                return;
            }
            if (send->failed) {
                lock.unlock();
                erase_sender(send);
                return;
            }
        }
        const auto &source = *send->file;
        auto source_failed = [&] {
            if (!send->cancelled && !stopping) {
                Bytes payload;
                put_u64(payload, send->tid);
                send_control(7, payload);
                report_send_error(send, "source file changed or unreadable");
            }
            erase_sender(send);
        };
        std::ifstream file(source.path, std::ios::binary);
        if (!file)
            return source_failed();
        auto send_chunk = [&](std::uint64_t index, bool retry) -> bool {
            {
                std::unique_lock<std::mutex> lock(send->mutex);
                send->cv.wait(lock, [&] {
                    return !send->paused || send->cancelled || send->failed || send->done || stopping;
                });
                if (send->failed || send->done)
                    return true;
            }
            if (send->cancelled || stopping || !source.unchanged())
                return false;
            const std::uint64_t offset = index * source.chunk_size;
            const std::size_t len = static_cast<std::size_t>(
                std::min<std::uint64_t>(source.chunk_size, source.total - offset));
            Bytes framed;
            framed.resize(kChunkHeaderSize);
            std::memcpy(framed.data(), kChunkMagic, 4);
            std::uint8_t *p = framed.data() + 4;
            for (int shift = 56; shift >= 0; shift -= 8)
                *p++ = static_cast<std::uint8_t>(send->tid >> shift);
            for (int shift = 56; shift >= 0; shift -= 8)
                *p++ = static_cast<std::uint8_t>(index >> shift);
            put_u32_at(p, static_cast<std::uint32_t>(len));
            p += 4;
            const Hash &hash = source.hashes[static_cast<std::size_t>(index)];
            std::memcpy(p, hash.data(), hash.size());
            file.seekg(static_cast<std::streamoff>(offset));
            const std::size_t header_size = framed.size();
            framed.resize(header_size + len);
            file.read(reinterpret_cast<char *>(framed.data() + header_size),
                      static_cast<std::streamsize>(len));
            if (static_cast<std::size_t>(file.gcount()) != len ||
                (retry && sha256_of(framed.data() + header_size, len) != hash))
                return false;
            const std::uint32_t app_stream = next_app_stream_++;
            // Slice writes to <=256 KiB so chunks larger than the session's
            // stream_queue_limit_bytes (e.g. 16 MiB chunk vs 8 MiB limit) never
            // deadlock against backpressure.
            constexpr std::size_t kWriteSlice = 256u * 1024;
            for (std::size_t slice_off = 0; slice_off < framed.size(); slice_off += kWriteSlice) {
                const std::size_t slice_len = std::min<std::size_t>(kWriteSlice, framed.size() - slice_off);
                Bytes piece(framed.begin() + slice_off, framed.begin() + slice_off + slice_len);
                while (!session.stream_write(app_stream, piece)) {
                    if (send->cancelled || stopping.load())
                        return false;
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }
            (void)session.stream_close(app_stream);
            return true;
        };
        for (std::uint64_t index = 0; index < source.hashes.size(); ++index) {
            bool have = false;
            {
                std::lock_guard<std::mutex> lock(send->mutex);
                have = bitmap_get(send->have_bitmap, index);
                if (send->cancelled)
                    return erase_sender(send);
            }
            if (have)
                continue;
            if (!send_chunk(index, false))
                return source_failed();
        }
        // Wait for DONE, resending any NACKed chunks.
        for (;;) {
            std::set<std::uint64_t> nacks;
            {
                std::unique_lock<std::mutex> lock(send->mutex);
                if (send->done || send->failed || send->cancelled || stopping.load())
                    break;
                send->cv.wait_for(lock, std::chrono::milliseconds(200));
                nacks.swap(send->nacks);
                if (send->cancelled || stopping.load())
                    break;
            }
            for (const std::uint64_t index : nacks) {
                if (!send_chunk(index, true))
                    return source_failed();
            }
        }
        erase_sender(send);
    }

    void erase_sender(const std::shared_ptr<SendTransfer> &send) {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = sends.find(send->tid);
        if (it != sends.end() && it->second == send)
            sends.erase(it);
    }

    void dispatch_control(const Bytes &frame) {
        Reader r{frame.data(), frame.size()};
        const std::uint8_t type = r.u8();
        switch (type) {
        case 1: { // OFFER
            RecvOffer offer;
            offer.tid = r.u64();
            offer.total = r.u64();
            offer.chunk_size = r.u32();
            offer.chunk_count = r.u64();
            offer.root = r.hash();
            const std::uint16_t name_len = r.u16();
            const Bytes name_bytes = r.bytes(name_len);
            offer.name.assign(reinterpret_cast<const char *>(name_bytes.data()), name_bytes.size());
            if (offer.chunk_size == 0 || offer.chunk_size > kMaxChunkSize)
                return;
            const std::uint64_t expected_count =
                offer.total == 0 ? 0 : (offer.total + offer.chunk_size - 1) / offer.chunk_size;
            if (expected_count != offer.chunk_count)
                return;
            // Guard against malicious OFFER claiming huge chunk_count before reserving memory.
            const std::size_t remaining = r.size - r.pos;
            if (offer.chunk_count > remaining / 32)
                return;
            offer.chunk_hashes.reserve(static_cast<std::size_t>(offer.chunk_count));
            for (std::uint64_t i = 0; i < offer.chunk_count; ++i)
                offer.chunk_hashes.push_back(r.hash());
            r.done();
            if (merkle_root(offer.chunk_hashes) != offer.root) {
                Bytes payload;
                put_u64(payload, offer.tid);
                send_control(3, payload); // REJECT inconsistent manifest immediately
                return;
            }
            WriteJob job;
            job.kind = WriteJob::Kind::Offer;
            job.offer = std::move(offer);
            enqueue_control(std::move(job));
            break;
        }
        case 2: { // RESUME_BITMAP
            const std::uint64_t tid = r.u64();
            const Bytes bitmap = r.bytes(frame.size() - r.pos);
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = sends.find(tid);
                if (it != sends.end())
                    send = it->second;
            }
            if (send) {
                std::lock_guard<std::mutex> lock(send->mutex);
                send->have_bitmap = bitmap;
                send->resume_received = true;
                // The receiver registers the offer before returning its bitmap.
                if (send->paused)
                    send_pause(*send);
                send->cv.notify_all();
            }
            break;
        }
        case 3: { // REJECT
            const std::uint64_t tid = r.u64();
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = sends.find(tid);
                if (it != sends.end())
                    send = it->second;
            }
            if (send) {
                {
                    std::lock_guard<std::mutex> lock(send->mutex);
                    send->failed = true;
                    send->cv.notify_all();
                }
                report_send_error(send, "transfer rejected by peer");
            }
            break;
        }
        case 4: { // PROGRESS
            const std::uint64_t tid = r.u64();
            const std::uint64_t verified = r.u64();
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = sends.find(tid);
                if (it != sends.end())
                    send = it->second;
            }
            if (send && cb.on_progress) {
                double speed = 0;
                {
                    std::lock_guard<std::mutex> lock(send->mutex);
                    bool init = send->last_progress_time != Clock::time_point{};
                    speed = sample_speed(send->last_progress_time, send->last_progress_bytes,
                                         send->speed_bps, init, verified);
                }
                cb.on_progress(tid, verified, send->file->total, speed);
            }
            break;
        }
        case 5: { // DONE
            const std::uint64_t tid = r.u64();
            const std::uint8_t ok = r.u8();
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = sends.find(tid);
                if (it != sends.end())
                    send = it->second;
            }
            if (send) {
                {
                    std::lock_guard<std::mutex> lock(send->mutex);
                    send->done = ok != 0;
                    send->failed = ok == 0;
                    send->cv.notify_all();
                }
                if (ok) {
                    if (cb.on_complete)
                        cb.on_complete(tid, send->file->path.u8string(), to_hex(send->file->full_sha));
                } else {
                    report_send_error(send, "receiver reported transfer failure");
                }
            }
            break;
        }
        case 6: { // NACK
            const std::uint64_t tid = r.u64();
            const std::uint64_t index = r.u64();
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto it = sends.find(tid);
                if (it != sends.end())
                    send = it->second;
            }
            if (send) {
                std::lock_guard<std::mutex> lock(send->mutex);
                if (index < send->file->hashes.size()) {
                    send->nacks.insert(index);
                    send->cv.notify_all();
                }
            }
            break;
        }
        case 7: { // CANCEL
            const std::uint64_t tid = r.u64();
            std::shared_ptr<SendTransfer> send;
            {
                std::lock_guard<std::mutex> lock(mutex);
                auto sit = sends.find(tid);
                if (sit != sends.end())
                    send = sit->second;
            }
            if (send) {
                {
                    std::lock_guard<std::mutex> lock(send->mutex);
                    send->cancelled = true;
                    send->cv.notify_all();
                }
                report_send_error(send, "transfer cancelled");
            }
            if (!cancel_receive(tid) && !send) {
                // OFFER is handled asynchronously. Replay a cancellation that
                // raced registration in FIFO order, before any same-ID retry.
                WriteJob job;
                job.kind = WriteJob::Kind::Cancel;
                job.tid = tid;
                enqueue_control(std::move(job));
            }
            break;
        }
        case 8: { // Sender pause/resume. Earlier receivers ignore this frame.
            const auto tid = r.u64();
            const auto paused = r.u8();
            r.done();
            if (paused > 1 || !cb.on_pause)
                return;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (!receives.count(tid))
                    return;
            }
            cb.on_pause(tid, paused != 0);
            break;
        }
        default:
            break;
        }
    }

};

TransferManager::TransferManager(Session &session, TransferConfig config, TransferCallbacks callbacks)
    : impl_(std::make_unique<Impl>(session, std::move(config), std::move(callbacks))) {}

TransferManager::~TransferManager() = default;

std::uint64_t TransferManager::send_file(const std::string &path) {
    return send_file_as(path, std::filesystem::u8path(path).filename().u8string());
}

std::uint64_t TransferManager::send_file_as(const std::string &path, const std::string &name,
                                            const std::function<bool()> &cancelled) {
    auto file = prepare_file(path, cancelled);
    return file ? send_prepared(std::move(file), name) : 0;
}

std::shared_ptr<const PreparedFile> TransferManager::prepare_file(
    const std::string &path, const std::function<bool()> &cancelled) {
    try {
        FilePreparation work(path, impl_->config.chunk_size);
        for (;;) {
            if (cancelled && cancelled())
                return {};
            if (auto file = work.step())
                return file;
        }
    } catch (const std::exception &e) {
        if (impl_->cb.on_error)
            impl_->cb.on_error(0, e.what());
        return {};
    }
}

std::uint64_t TransferManager::send_prepared(std::shared_ptr<const PreparedFile> file,
                                             const std::string &name) {
    if (!file || file->chunk_size != impl_->config.chunk_size || !file->unchanged()) {
        if (impl_->cb.on_error)
            impl_->cb.on_error(0, "source file changed or incompatible prepared file");
        return 0;
    }
    const auto total = file->total;
    const auto &hashes = file->hashes;
    const auto tid = impl_->transfer_id(file->full_sha, name);
    impl_->reap_finished_senders();
    if (name.size() > 512) {
        if (impl_->cb.on_error)
            impl_->cb.on_error(tid, "file name too long");
        return 0;
    }
    if (name.empty() || name != sanitize_name(name)) {
        if (impl_->cb.on_error)
            impl_->cb.on_error(tid, "invalid file name");
        return 0;
    }
    if (impl_->session.selected_path() == "relay" && !impl_->config.allow_relay_bulk) {
        std::uint64_t limit = impl_->config.relay_limit_bytes;
        if (limit == 0)
            limit = impl_->session.sdk_config().max_relay_bytes;
        if (limit != 0 && total > limit) {
            if (impl_->cb.on_error)
                impl_->cb.on_error(tid, "relay path byte budget exceeded; refusing bulk transfer");
            return 0;
        }
    }
    auto send = std::make_shared<Impl::SendTransfer>();
    send->tid = tid;
    send->file = std::move(file);
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->sends.count(tid)) {
            if (impl_->cb.on_error)
                impl_->cb.on_error(tid, "identical transfer already in progress");
            return 0;
        }
        impl_->sends[tid] = send;
    }
    Bytes payload;
    put_u64(payload, tid);
    put_u64(payload, total);
    put_u32(payload, send->file->chunk_size);
    put_u64(payload, hashes.size());
    payload.insert(payload.end(), send->file->root.begin(), send->file->root.end());
    put_u16(payload, static_cast<std::uint16_t>(name.size()));
    payload.insert(payload.end(), name.begin(), name.end());
    for (const auto &h : hashes)
        payload.insert(payload.end(), h.begin(), h.end());
    impl_->send_control(1, payload);
    Impl::SenderThreadEntry entry;
    auto finished_flag = entry.finished;
    entry.thread = std::thread([this, send, finished_flag] {
        impl_->run_sender(send);
        finished_flag->store(true);
    });
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->sender_threads.push_back(std::move(entry));
    }
    return tid;
}

bool TransferManager::set_paused(std::uint64_t transfer_id, bool paused) {
    std::shared_ptr<Impl::SendTransfer> send;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        auto it = impl_->sends.find(transfer_id);
        if (it == impl_->sends.end())
            return false;
        send = it->second;
    }
    std::lock_guard<std::mutex> lock(send->mutex);
    if (send->cancelled || send->done || send->failed)
        return false;
    if (send->paused != paused) {
        send->paused = paused;
        if (send->resume_received)
            impl_->send_pause(*send);
        send->cv.notify_all();
    }
    return true;
}

void TransferManager::cancel(std::uint64_t transfer_id) {
    std::shared_ptr<Impl::SendTransfer> send;
    std::shared_ptr<Impl::RecvTransfer> recv;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        auto sit = impl_->sends.find(transfer_id);
        if (sit != impl_->sends.end())
            send = sit->second;
        auto rit = impl_->receives.find(transfer_id);
        if (rit != impl_->receives.end())
            recv = rit->second;
        else if (impl_->checking && impl_->checking->tid == transfer_id)
            recv = impl_->checking;
        if (recv)
            recv->cancelled = true;
    }
    if (send) {
        {
            std::lock_guard<std::mutex> lock(send->mutex);
            send->cancelled = true;
            send->cv.notify_all();
        }
        Bytes payload;
        put_u64(payload, transfer_id);
        impl_->send_control(7, payload);
        impl_->report_send_error(send, "cancelled");
    }
    if (recv) {
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->receives.erase(transfer_id);
        }
        Bytes payload;
        put_u64(payload, transfer_id);
        impl_->send_control(7, payload); // tell the sender, if any
    }
}

} // namespace p2p
