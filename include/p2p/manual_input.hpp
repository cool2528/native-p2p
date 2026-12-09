#pragma once

#include <chrono>
#include <memory>
#include <optional>
#include <string>

namespace p2p {

// One thread owns construction, polling and destruction, and exclusively reads
// process stdin. No worker thread, global keyboard hook or signal handler.
class ManualInput final {
public:
    ManualInput();
    ~ManualInput();
    ManualInput(const ManualInput&) = delete;
    ManualInput& operator=(const ManualInput&) = delete;
    ManualInput(ManualInput&&) = delete;
    ManualInput& operator=(ManualInput&&) = delete;

    // At most one line, without LF and its optional preceding CR. An empty
    // string is a real empty line; nullopt means no complete line. At EOF, an
    // unterminated last line is returned once. Zero/negative timeout never waits.
    // The caller supplies cancellation/deadline checks between bounded polls.
    // Limits: 16384 content bytes per line, 32768 buffered bytes in total.
    // Windows interactive input accepts printable ASCII; redirected input is
    // byte-preserving. Only an actual console output receives interactive echo.
    std::optional<std::string> poll(std::chrono::milliseconds timeout);

    // True only after the source ended AND all buffered lines were delivered.
    bool eof() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
