#pragma once

#include "p2p/session.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace p2p {

struct PreparedFile;

// Builds the same immutable manifest as TransferManager::prepare_file, without
// borrowing a Session. A scheduler can yield, pause or cancel between chunks.
class FilePreparation {
  public:
    FilePreparation(const std::string &path, std::uint32_t chunk_size);
    ~FilePreparation();
    FilePreparation(const FilePreparation &) = delete;
    FilePreparation &operator=(const FilePreparation &) = delete;

    // Processes at most one chunk. Returns null while more work is needed.
    // Do not call again after success or an exception.
    std::shared_ptr<const PreparedFile> step();
    std::uint64_t processed() const { return processed_; }
    std::uint64_t total() const { return total_; }

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::uint64_t processed_ = 0;
    std::uint64_t total_ = 0;
};

struct TransferMeta {
    std::uint64_t transfer_id = 0;
    std::string name;
    std::uint64_t total_size = 0;
    std::uint32_t chunk_size = 0;
    std::uint64_t chunk_count = 0;
    std::string merkle_root_hex;
    std::uint64_t resume_from_bytes = 0; // verified bytes already on disk (receiver)
};

struct TransferConfig {
    std::string save_dir; // required for receiving
    std::uint32_t chunk_size = 4u * 1024 * 1024;
    // Relay guard: refuse bulk sends on relay paths above this many bytes
    // unless allow_relay_bulk. 0 = fall back to the session's max_relay_bytes.
    std::uint64_t relay_limit_bytes = 0;
    bool allow_relay_bulk = false;
    // Fallback handlers for non-transfer streams sharing this session.
    std::function<void(std::uint32_t stream_id, const Bytes &data)> host_on_stream_data;
    std::function<void(std::uint32_t stream_id)> host_on_stream_eof;
    // Both hosts must opt in. Distinguishes simultaneous transfers with
    // identical content when each file has a unique name on the wire.
    bool named_transfer_ids = false;
};

struct TransferCallbacks {
    // Receiver side: return false to reject an incoming transfer offer.
    std::function<bool(const TransferMeta &meta)> on_offer;
    std::function<void(std::uint64_t transfer_id, std::uint64_t done_bytes, std::uint64_t total_bytes,
                       double speed_bps)> on_progress;
    std::function<void(std::uint64_t transfer_id, const std::string &path,
                       const std::string &sha256_hex)> on_complete;
    std::function<void(std::uint64_t transfer_id, const std::string &error)> on_error;
    std::function<void(std::uint64_t transfer_id, bool paused)> on_pause;
    // Local IO progress only. Resume verification runs before on_offer.
    std::function<void(std::uint64_t transfer_id, const std::string &name, bool resuming,
                       std::uint64_t processed, std::uint64_t total)> on_verify;
};

// GB-scale reliable file transfer over Session streams (legacy or QUIC).
//
// Protocol: stream 0 is the control stream (OFFER / RESUME_BITMAP /
// PROGRESS / DONE / CANCEL messages). Each chunk travels on its own
// stream whose payload is prefixed with
//   "NPC1" || transfer_id u64BE || chunk_index u64BE || data_len u32BE || sha256(chunk)
// Chunk SHA-256s are listed in the OFFER manifest (root = pairwise Merkle
// tree over them); the receiver verifies every chunk hash, persists verified
// chunks to "<name>.np2p.part" plus a "<name>.np2p.state" bitmap, and the
// sender skips chunks the receiver already has. Destroying and recreating
// the manager/session against the same save directory therefore resumes
// interrupted transfers without re-sending verified bytes.
//
// One TransferManager owns the session's stream callbacks while alive (raw
// non-transfer streams are sniffed and forwarded to the host handlers).
// App stream 0 is reserved for transfer control: do not send raw data on it
// while a manager is attached. The manager may be attached before or after
// Session::start(); destroy it before destroying the Session, and never from
// inside one of its own callbacks (same rule as Session callbacks).
// Network threads never touch the disk (offer handling aside): a dedicated
// writer thread performs pre-sized writes from a bounded (32 MiB) queue,
// which together with Session stream backpressure bounds memory end to end.
class TransferManager {
  public:
    TransferManager(Session &session, TransferConfig config, TransferCallbacks callbacks);
    ~TransferManager();
    TransferManager(const TransferManager &) = delete;
    TransferManager &operator=(const TransferManager &) = delete;

    // Starts sending in the background; returns the transfer id (0 on error).
    std::uint64_t send_file(const std::string &path);
    // UTF-8 source path. A host can use an opaque file ID on the wire so the
    // local path never becomes a remote save path. The cancellation predicate
    // is called only while hashing, before this function returns.
    std::uint64_t send_file_as(const std::string &path, const std::string &name,
                               const std::function<bool()> &cancelled = {});
    // Immutable manifest. Each recipient still owns its stream, bitmap and callbacks.
    std::shared_ptr<const PreparedFile> prepare_file(const std::string &path,
                                                     const std::function<bool()> &cancelled = {});
    std::uint64_t send_prepared(std::shared_ptr<const PreparedFile> file, const std::string &name);
    bool set_paused(std::uint64_t transfer_id, bool paused);
    void cancel(std::uint64_t transfer_id);

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
