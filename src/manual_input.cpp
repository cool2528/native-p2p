#include "p2p/manual_input.hpp"

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace p2p {
namespace {
constexpr std::size_t max_line = 16384;
constexpr std::size_t max_buffer = 32768;
constexpr std::size_t read_chunk = 4096;
using Clock = std::chrono::steady_clock;

[[noreturn]] void input_error(const char* operation, unsigned long error) {
    // Never include input contents (pairing codes) in diagnostics.
    throw std::runtime_error(std::string("manual stdin: ") + operation + " (" +
                             std::to_string(error) + ")");
}
} // namespace

struct ManualInput::Impl {
    std::string buffer;
    std::size_t tail_size = 0;
    bool ended = false;
#ifdef _WIN32
    enum class Source { console, pipe, disk } source = Source::disk;
    HANDLE input = INVALID_HANDLE_VALUE;
    HANDLE echo_output = INVALID_HANDLE_VALUE;
    DWORD saved_mode = 0;
    bool restore_mode = false;
    bool after_cr = false;
    std::array<INPUT_RECORD, 64> records{};
    DWORD record_count = 0;
    DWORD record_index = 0;
#else
    int saved_flags = -1;
    bool restore_flags = false;
#endif

    Impl() {
        // Allocate before changing terminal state, so constructor exceptions
        // never leave a changed console mode/fd flag without an owner.
        buffer.reserve(max_buffer);
#ifdef _WIN32
        input = GetStdHandle(STD_INPUT_HANDLE);
        if (input == nullptr || input == INVALID_HANDLE_VALUE) {
            ended = true;
            return;
        }
        if (GetConsoleMode(input, &saved_mode)) {
            source = Source::console;
            DWORD output_mode = 0;
            echo_output = GetStdHandle(STD_OUTPUT_HANDLE);
            if (!GetConsoleMode(echo_output, &output_mode)) {
                echo_output = GetStdHandle(STD_ERROR_HANDLE);
                if (!GetConsoleMode(echo_output, &output_mode))
                    echo_output = INVALID_HANDLE_VALUE;
            }
            const DWORD mode = (saved_mode & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) |
                               ENABLE_PROCESSED_INPUT;
            if (!SetConsoleMode(input, mode))
                input_error("SetConsoleMode", GetLastError());
            restore_mode = true;
        } else {
            SetLastError(ERROR_SUCCESS);
            const DWORD type = GetFileType(input);
            if (type == FILE_TYPE_PIPE) {
                source = Source::pipe;
            } else if (type == FILE_TYPE_DISK) {
                source = Source::disk;
            } else if (type == FILE_TYPE_CHAR) {
                // A non-console character stdin (e.g. NUL) is not a bounded
                // readable console/pipe/file. Do not issue a blocking read.
                ended = true;
            } else {
                input_error("GetFileType/unsupported stdin", GetLastError());
            }
        }
#else
        saved_flags = ::fcntl(STDIN_FILENO, F_GETFL);
        if (saved_flags == -1)
            input_error("fcntl(F_GETFL)", static_cast<unsigned long>(errno));
        if (::fcntl(STDIN_FILENO, F_SETFL, saved_flags | O_NONBLOCK) == -1)
            input_error("fcntl(F_SETFL)", static_cast<unsigned long>(errno));
        restore_flags = true;
#endif
    }

    ~Impl() noexcept {
#ifdef _WIN32
        if (restore_mode)
            (void)SetConsoleMode(input, saved_mode);
#else
        if (restore_flags) {
            int result;
            do {
                result = ::fcntl(STDIN_FILENO, F_SETFL, saved_flags);
            } while (result == -1 && errno == EINTR);
        }
#endif
    }

    void append(const char* bytes, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) {
            const char ch = bytes[i];
            if (buffer.size() == max_buffer)
                throw std::runtime_error("manual stdin: buffer exceeds 32768 bytes");
            if (ch == '\n') {
                tail_size = 0;
            } else {
                ++tail_size;
                // A CR immediately after max_line bytes may still be the CRLF
                // delimiter. No other 16385th byte is accepted.
                if (tail_size > max_line && !(tail_size == max_line + 1 && ch == '\r'))
                    throw std::runtime_error("manual stdin: line exceeds 16384 bytes");
            }
            buffer.push_back(ch);
        }
    }

    std::optional<std::string> take_line() {
        const auto newline = buffer.find('\n');
        if (newline != std::string::npos) {
            std::string line = buffer.substr(0, newline);
            buffer.erase(0, newline + 1);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            return line;
        }
        if (ended && !buffer.empty()) {
            std::string line;
            line.swap(buffer);
            tail_size = 0;
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            return line;
        }
        return std::nullopt;
    }

#ifdef _WIN32
    static bool pipe_eof(DWORD error) noexcept {
        return error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED ||
               error == ERROR_HANDLE_EOF;
    }

    void echo(const std::string& text) noexcept {
        if (echo_output != INVALID_HANDLE_VALUE && !text.empty()) {
            DWORD written = 0;
            // This handle was verified by GetConsoleMode. Never WriteFile or
            // cout here: redirected logs must not receive pairing credentials.
            (void)WriteConsoleA(echo_output, text.data(), static_cast<DWORD>(text.size()),
                                &written, nullptr);
        }
    }

    bool console_step(int wait_ms) {
        if (record_index == record_count) {
            const DWORD result = WaitForSingleObject(input, static_cast<DWORD>(wait_ms));
            if (result == WAIT_TIMEOUT)
                return false;
            if (result != WAIT_OBJECT_0)
                input_error("WaitForSingleObject", GetLastError());
            DWORD available = 0;
            if (!GetNumberOfConsoleInputEvents(input, &available))
                input_error("GetNumberOfConsoleInputEvents", GetLastError());
            if (available == 0)
                return false;
            if (!ReadConsoleInputW(input, records.data(),
                                   (std::min)(available, static_cast<DWORD>(records.size())),
                                   &record_count))
                input_error("ReadConsoleInputW", GetLastError());
            record_index = 0;
        }
        std::string output;
        output.reserve(192);
        // Bounded work, including key-repeat records and non-character events.
        // Unprocessed records/repeats remain in this object for the next poll.
        for (unsigned work = 0; work < 64 && record_index < record_count; ++work) {
            auto& record = records[record_index];
            if (record.EventType != KEY_EVENT || !record.Event.KeyEvent.bKeyDown ||
                record.Event.KeyEvent.wRepeatCount == 0) {
                ++record_index;
                continue;
            }
            auto& key = record.Event.KeyEvent;
            const wchar_t ch = key.uChar.UnicodeChar;
            if (--key.wRepeatCount == 0)
                ++record_index;
            if (ch == 4 || ch == 26) { // Ctrl+D, plus Windows Ctrl+Z.
                ended = true;
                output += "\r\n";
                break;
            }
            if (ch == L'\n' && after_cr) {
                after_cr = false;
                continue;
            }
            if (ch == L'\r' || ch == L'\n') {
                after_cr = ch == L'\r';
                append("\n", 1);
                output += "\r\n";
                break;
            }
            if (ch == 0)
                continue; // Arrow/modifier/function keys are not readable text.
            after_cr = false;
            if (ch == L'\b' || ch == 127) {
                if (tail_size != 0) {
                    buffer.pop_back();
                    --tail_size;
                    output += "\b \b";
                }
            } else if (ch >= L' ' && ch <= L'~') {
                const char ascii = static_cast<char>(ch);
                append(&ascii, 1);
                output += ascii;
            }
        }
        echo(output);
        return true;
    }

    bool read_step(int wait_ms) {
        if (source == Source::console)
            return console_step(wait_ms);
        DWORD wanted = static_cast<DWORD>(read_chunk);
        if (source == Source::pipe) {
            DWORD available = 0;
            if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr)) {
                const DWORD error = GetLastError();
                if (pipe_eof(error)) {
                    ended = true;
                    return true;
                }
                input_error("PeekNamedPipe", error);
            }
            if (available == 0) {
                if (wait_ms == 0)
                    return false;
                // Pipe handles are not useful readiness wait objects. Sleep in
                // short bounded slices rather than spinning on an empty pipe.
                Sleep(static_cast<DWORD>((std::min)(wait_ms, 5)));
                return true;
            }
            wanted = (std::min)(wanted, available); // Always strictly positive.
        }
        std::array<char, read_chunk> bytes{};
        DWORD received = 0;
        const BOOL ok = ReadFile(input, bytes.data(), wanted, &received, nullptr);
        const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        if (received != 0)
            append(bytes.data(), received);
        if (!ok && error != ERROR_MORE_DATA) {
            if (pipe_eof(error)) {
                ended = true;
            } else {
                input_error("ReadFile", error);
            }
        } else if (received == 0) {
            if (source == Source::disk)
                ended = true;
            else
                return false; // Zero-byte pipe write is not EOF; never spin.
        }
        return true;
    }
#else
    bool read_step(int wait_ms) {
        pollfd descriptor{STDIN_FILENO, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, wait_ms);
        if (ready == 0)
            return false;
        if (ready == -1) {
            if (errno == EINTR)
                return true; // Outer loop recomputes remaining deadline.
            input_error("poll", static_cast<unsigned long>(errno));
        }
        if ((descriptor.revents & POLLNVAL) != 0)
            input_error("poll/POLLNVAL", static_cast<unsigned long>(EBADF));
        if ((descriptor.revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            return false;
        std::array<char, read_chunk> bytes{};
        const auto received = ::read(STDIN_FILENO, bytes.data(), bytes.size());
        if (received > 0) {
            append(bytes.data(), static_cast<std::size_t>(received));
        } else if (received == 0) {
            ended = true;
        } else if (errno == EINTR) {
            return true;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return false;
        } else {
            input_error("read", static_cast<unsigned long>(errno));
        }
        return true;
    }
#endif

    std::optional<std::string> poll(std::chrono::milliseconds timeout) {
        if (auto line = take_line())
            return line;
        if (ended)
            return std::nullopt;
        // Bound conversion and time_point arithmetic even for accidental huge
        // caller durations. Required 0..1000 ms values pass through unchanged.
        timeout = (std::max)(std::chrono::milliseconds::zero(),
                             (std::min)(timeout, std::chrono::milliseconds(INT_MAX)));
        const auto deadline = Clock::now() + timeout;
        bool first = true;
        while (true) {
            const auto now = Clock::now();
            if (!first && now >= deadline)
                return std::nullopt;
            first = false;
            // Round down: never request a kernel wait longer than the budget.
            const int remaining = now >= deadline ? 0 : static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            const bool progressed = read_step(remaining);
            if (auto line = take_line())
                return line;
            if (ended || !progressed)
                return std::nullopt;
        }
    }
};

ManualInput::ManualInput() : impl_(std::make_unique<Impl>()) {}
ManualInput::~ManualInput() = default;
std::optional<std::string> ManualInput::poll(std::chrono::milliseconds timeout) {
    return impl_->poll(timeout);
}
bool ManualInput::eof() const noexcept {
    return impl_->ended && impl_->buffer.empty();
}

} // namespace p2p
