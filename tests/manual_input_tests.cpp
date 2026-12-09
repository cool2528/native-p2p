#include "p2p/manual_input.hpp"

#include <chrono>
#include <cstdio>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {
using namespace std::chrono_literals;
void check(bool condition, const char* description) {
    if (!condition)
        throw std::runtime_error(description);
}

#ifdef _WIN32
using NativeInput = HANDLE;
class StdinSwap final {
public:
    explicit StdinSwap(NativeInput input) : saved_(GetStdHandle(STD_INPUT_HANDLE)) {
        check(SetStdHandle(STD_INPUT_HANDLE, input) != 0, "SetStdHandle failed");
    }
    ~StdinSwap() { (void)SetStdHandle(STD_INPUT_HANDLE, saved_); }
    StdinSwap(const StdinSwap&) = delete;
    StdinSwap& operator=(const StdinSwap&) = delete;
private:
    HANDLE saved_;
};
#else
using NativeInput = int;
class StdinSwap final {
public:
    explicit StdinSwap(NativeInput input) : saved_(::dup(STDIN_FILENO)) {
        check(saved_ != -1, "dup stdin failed");
        if (::dup2(input, STDIN_FILENO) == -1) {
            ::close(saved_);
            throw std::runtime_error("dup2 stdin failed");
        }
    }
    ~StdinSwap() {
        (void)::dup2(saved_, STDIN_FILENO);
        (void)::close(saved_);
    }
    StdinSwap(const StdinSwap&) = delete;
    StdinSwap& operator=(const StdinSwap&) = delete;
private:
    int saved_;
};
#endif

#ifdef _WIN32
std::string path_utf8(const std::wstring& path) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, path.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (size <= 0)
        return "<path conversion failed>";
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, path.c_str(), -1, result.data(), size, nullptr, nullptr) == 0)
        return "<path conversion failed>";
    result.pop_back();
    return result;
}

[[noreturn]] void fixture_error(const std::string& operation, DWORD error,
                               const std::wstring& directory, const char* source, DWORD length) {
    throw std::runtime_error(operation + " (win32=" + std::to_string(error) +
                             ", source=" + source + ", returned_length=" + std::to_string(length) +
                             ", directory=" + path_utf8(directory) + ")");
}

std::wstring fixture_directory(DWORD& length) {
    // The caller/CI owns TEMP and TMP. Only inspect the selected directory;
    // never create directories, repair ACLs or alter the process environment.
    const char* source = "GetTempPathW";
    wchar_t path[MAX_PATH + 1]{};
    length = GetTempPathW(MAX_PATH + 1, path);
    const DWORD path_error = GetLastError();
    if (length == 0)
        fixture_error("GetTempPathW failed", path_error, L"", source, length);
    if (length >= MAX_PATH + 1)
        fixture_error("GetTempPathW path too long", ERROR_BUFFER_OVERFLOW,
                      L"<exceeds buffer>", source, length);
    std::wstring directory = path;
    if (!directory.empty() && directory.back() != L'\\' && directory.back() != L'/')
        directory += L'\\';
    if (directory.empty() || directory.size() > MAX_PATH - 14)
        fixture_error("temporary directory exceeds GetTempFileNameW MAX_PATH-14",
                      ERROR_BUFFER_OVERFLOW, directory, source, length);
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        fixture_error("GetFileAttributesW failed", error, directory, source, length);
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        fixture_error("temporary path is not a directory", ERROR_DIRECTORY, directory, source, length);
    return directory;
}
#endif

class FileInput final {
public:
    explicit FileInput(const std::string& text) {
#ifdef _WIN32
        // MSVC tmpfile() uses the drive root. Use the validated OS temp path;
        // the CI driver can set TEMP/TMP in this test process's environment.
        const char* source = "GetTempPathW";
        DWORD length = 0;
        const std::wstring directory = fixture_directory(length);
        wchar_t path[MAX_PATH + 1]{};
        if (GetTempFileNameW(directory.c_str(), L"mpi", 0, path) == 0) {
            const DWORD error = GetLastError();
            fixture_error("GetTempFileNameW failed", error, directory, source, length);
        }
        const auto open_error = _wfopen_s(&file_, path, L"w+bTDN");
        if (open_error != 0 || file_ == nullptr) {
            const DWORD error = GetLastError();
            // The CRT never took delete-on-close ownership if opening failed.
            (void)DeleteFileW(path);
            fixture_error("_wfopen_s failed; errno=" + std::to_string(open_error),
                          error, directory, source, length);
        }
#else
        file_ = std::tmpfile();
        check(file_ != nullptr, "tmpfile failed");
#endif
        if (std::fwrite(text.data(), 1, text.size(), file_) != text.size() ||
            std::fflush(file_) != 0 || std::fseek(file_, 0, SEEK_SET) != 0) {
            std::fclose(file_);
            throw std::runtime_error("temporary input write/rewind failed");
        }
    }
    ~FileInput() { std::fclose(file_); }
    FileInput(const FileInput&) = delete;
    FileInput& operator=(const FileInput&) = delete;
    NativeInput handle() const {
#ifdef _WIN32
        return reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file_)));
#else
        return ::fileno(file_);
#endif
    }
private:
    std::FILE* file_ = nullptr;
};

class PipeInput final {
public:
    PipeInput() {
#ifdef _WIN32
        check(CreatePipe(&reader_, &writer_, nullptr, 0) != 0, "CreatePipe failed");
#else
        int descriptors[2];
        check(::pipe(descriptors) == 0, "pipe failed");
        reader_ = descriptors[0];
        writer_ = descriptors[1];
#endif
    }
    ~PipeInput() {
        close_writer();
#ifdef _WIN32
        CloseHandle(reader_);
#else
        ::close(reader_);
#endif
    }
    NativeInput handle() const { return reader_; }
    void write(const std::string& text) {
#ifdef _WIN32
        DWORD written = 0;
        check(WriteFile(writer_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) &&
                  written == text.size(), "pipe write failed");
#else
        check(::write(writer_, text.data(), text.size()) == static_cast<ssize_t>(text.size()),
              "pipe write failed");
#endif
    }
    void close_writer() {
#ifdef _WIN32
        if (writer_ != INVALID_HANDLE_VALUE) {
            CloseHandle(writer_);
            writer_ = INVALID_HANDLE_VALUE;
        }
#else
        if (writer_ != -1) {
            ::close(writer_);
            writer_ = -1;
        }
#endif
    }
private:
#ifdef _WIN32
    HANDLE reader_ = INVALID_HANDLE_VALUE;
    HANDLE writer_ = INVALID_HANDLE_VALUE;
#else
    int reader_ = -1;
    int writer_ = -1;
#endif
};

void expect_line(p2p::ManualInput& input, const std::string& expected) {
    const auto line = input.poll(100ms);
    check(line.has_value() && *line == expected, "line value mismatch");
}
} // namespace

// The parent runner may call this function; deliberately no main or network.
// Every fixture and ManualInput lives on this calling thread.
int run_manual_input_tests() {
    int failed = 0;
    const auto test = [&failed](const char* name, const std::function<void()>& body) {
        try {
            body();
        } catch (const std::exception& problem) {
            ++failed;
            std::cerr << "manual input test " << name << ": " << problem.what() << '\n';
        }
    };
    test("CRLF, empty, buffered, final EOF line", [] {
        FileInput file("first\r\n\nthird\nlast");
        StdinSwap swap(file.handle());
        p2p::ManualInput input;
        expect_line(input, "first");
        expect_line(input, "");
        expect_line(input, "third");
        expect_line(input, "last");
        check(input.eof(), "EOF not true after final line");
        check(!input.poll(0ms) && input.eof(), "EOF tail returned twice");
    });
    test("empty source", [] {
        FileInput file("");
        StdinSwap swap(file.handle());
        p2p::ManualInput input;
        check(!input.poll(100ms) && input.eof(), "empty file did not reach EOF");
    });
    test("open idle pipe, partial input and hard EOF", [] {
        PipeInput pipe;
        StdinSwap swap(pipe.handle());
        p2p::ManualInput input;
        const auto start = std::chrono::steady_clock::now();
        check(!input.poll(0ms), "idle poll(0) returned line");
        check(!input.poll(25ms), "idle poll returned line");
        check(std::chrono::steady_clock::now() - start < 250ms, "idle pipe exceeded budget");
        check(!input.eof(), "live empty pipe is EOF");
        pipe.write("part");
        check(!input.poll(0ms), "partial pipe line returned early");
        pipe.write("ial\r\n\nend");
        expect_line(input, "partial");
        expect_line(input, "");
        check(!input.poll(0ms) && !input.eof(), "open pipe tail returned early");
        pipe.close_writer();
        expect_line(input, "end");
        check(input.eof() && !input.poll(0ms), "pipe EOF tail repeated");
    });
    test("16384 bytes with CRLF across reads", [] {
        const std::string maximum(16384, 'a');
        FileInput file(maximum + "\r\n" + maximum);
        StdinSwap swap(file.handle());
        p2p::ManualInput input;
        expect_line(input, maximum);
        expect_line(input, maximum);
        check(input.eof(), "maximum EOF tail not drained");
    });
    test("16385 bytes rejected and state restored after error", [] {
        FileInput file(std::string(16385, 'a') + "\n");
        StdinSwap swap(file.handle());
#ifndef _WIN32
        const int flags = ::fcntl(STDIN_FILENO, F_GETFL);
#endif
        bool caught = false;
        try {
            p2p::ManualInput input;
            (void)input.poll(100ms);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        check(caught, "overlong line accepted");
#ifndef _WIN32
        check(::fcntl(STDIN_FILENO, F_GETFL) == flags, "fd flags not restored on exception");
#endif
    });
    test("many buffered lines exceed total stream capacity", [] {
        std::string text;
        for (int i = 0; i < 20000; ++i)
            text += "x\n";
        FileInput file(text);
        StdinSwap swap(file.handle());
        p2p::ManualInput input;
        for (int i = 0; i < 20000; ++i)
            expect_line(input, "x");
        check(!input.poll(100ms) && input.eof(), "stream EOF not reached");
    });
#ifndef _WIN32
    test("fd flags preserved on normal destruction", [] {
        PipeInput pipe;
        StdinSwap swap(pipe.handle());
        const int flags = ::fcntl(STDIN_FILENO, F_GETFL);
        {
            p2p::ManualInput input;
            check((::fcntl(STDIN_FILENO, F_GETFL) & O_NONBLOCK) != 0, "stdin not nonblocking");
            check(!input.poll(1ms), "idle pipe produced line");
        }
        check(::fcntl(STDIN_FILENO, F_GETFL) == flags, "fd flags not restored normally");
    });
#endif
    return failed;
}
