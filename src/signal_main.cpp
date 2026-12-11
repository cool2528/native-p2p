#include "p2p/signaling.hpp"

#include <charconv>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace {
int integer(std::string_view text, int minimum, int maximum) {
    int value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
        value < minimum || value > maximum)
        throw std::invalid_argument("Invalid numeric argument");
    return value;
}
bool valid_env_name(std::string_view name) {
    if (name.empty() || name.size() > 128) return false;
    const auto letter = [](char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_';
    };
    if (!letter(name.front())) return false;
    for (char ch : name)
        if (!letter(ch) && !(ch >= '0' && ch <= '9')) return false;
    return true;
}
void usage() {
    std::cout <<
        "Usage: p2p_signal [--bind ADDRESS] [--port 1..65535]\n"
        "                  [--cert CHAIN.pem --key KEY.pem | --plain]\n"
        "                  [--seconds 1..86400] [--token-env VARIABLE]\n"
        "                  [--token-secret-env VARIABLE] [--max-clients 1..100000]\n"
        "                  [--idle-timeout-seconds 0..3600] (0 disables)\n"
        "                  [--global-queue-frames N] [--global-queue-bytes N]\n"
        "Defaults: --bind 127.0.0.1 --port 39001 --seconds 60\n"
        "          --token-env P2P_SIGNAL_TOKEN, TLS enabled\n"
        "--plain permits only 127.0.0.1, ::1 or localhost.\n"
        "A remote bind requires TLS and a nonempty token environment variable (or\n"
        "--token-secret-env for short-lived HMAC tokens).\n"
        "Token values are read from the environment and never printed.\n";
}
} // namespace

int main(int argc, char** argv) {
    try {
        p2p::BrokerConfig config;
        std::string token_env = "P2P_SIGNAL_TOKEN";
        std::string token_secret_env;
        bool saw_plain = false;
        for (int index = 1; index < argc; ++index) {
            const std::string_view option(argv[index]);
            if (option == "--help" || option == "-h") { usage(); return 0; }
            if (option == "--plain") {
                if (saw_plain) throw std::invalid_argument("Repeated --plain option");
                saw_plain = config.plain = true;
                continue;
            }
            if (option != "--bind" && option != "--port" && option != "--cert" &&
                option != "--key" && option != "--seconds" && option != "--token-env" &&
                option != "--token-secret-env" && option != "--max-clients" &&
                option != "--idle-timeout-seconds" && option != "--global-queue-frames" &&
                option != "--global-queue-bytes")
                throw std::invalid_argument("Unknown broker option (use --help)");
            if (++index == argc) throw std::invalid_argument("Missing broker option value");
            const std::string_view value(argv[index]);
            if (value.empty()) throw std::invalid_argument("Empty broker option value");
            if (option == "--bind") config.bind = value;
            else if (option == "--port") config.port = static_cast<std::uint16_t>(integer(value, 1, 65535));
            else if (option == "--cert") config.cert_file = value;
            else if (option == "--key") config.key_file = value;
            else if (option == "--seconds") config.run_seconds = integer(value, 1, 86400);
            else if (option == "--token-env") {
                if (!valid_env_name(value)) throw std::invalid_argument("Invalid token environment variable name");
                token_env = value;
            }
            else if (option == "--token-secret-env") {
                if (!valid_env_name(value)) throw std::invalid_argument("Invalid token secret environment variable name");
                token_secret_env = value;
            }
            else if (option == "--max-clients") config.max_clients = static_cast<std::size_t>(integer(value, 1, 100000));
            else if (option == "--idle-timeout-seconds") config.idle_timeout_ms = integer(value, 0, 3600) * 1000;
            else if (option == "--global-queue-frames") config.global_queue_frames = static_cast<std::size_t>(integer(value, 1, 10000000));
            else if (option == "--global-queue-bytes") config.global_queue_bytes = static_cast<std::size_t>(integer(value, 1, 1073741824));
        }
        if (config.plain && (!config.cert_file.empty() || !config.key_file.empty()))
            throw std::invalid_argument("Use certificate/key options only with TLS");
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4996)
#endif
        const char* token = std::getenv(token_env.c_str());
        const char* token_secret = token_secret_env.empty() ? nullptr : std::getenv(token_secret_env.c_str());
#ifdef _MSC_VER
#pragma warning(pop)
#endif
        if (token) config.token = token;
        if (!token_secret_env.empty() && !token_secret)
            throw std::invalid_argument("Token secret environment variable is not set");
        if (token_secret) config.token_secret = token_secret;
        return p2p::run_broker(config);
    } catch (const std::exception& error) {
        std::cerr << "Signaling broker: " << error.what() << '\n';
        return 1;
    }
}
