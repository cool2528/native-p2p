#pragma once
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
namespace p2p {
inline std::string json_string(const std::string &s) {
    static constexpr char h[] = "0123456789abcdef";
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            o += '\\';
            o += static_cast<char>(c);
        } else if (c == '\n')
            o += "\\n";
        else if (c == '\r')
            o += "\\r";
        else if (c == '\t')
            o += "\\t";
        else if (c < 32) {
            o += "\\u00";
            o += h[c >> 4];
            o += h[c & 15];
        } else
            o += static_cast<char>(c);
    }
    return o + '"';
}
inline void event(const std::string &name, const std::string &fields = "") {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count();
    std::cout << "{\"time_ms\":" << ms << ",\"event\":" << json_string(name)
              << (fields.empty() ? "" : "," + fields) << "}" << std::endl;
}
inline int integer(const std::string &s, int lo, int hi) {
    int n = 0;
    auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || n < lo || n > hi)
        throw std::invalid_argument("Invalid numeric option");
    return n;
}
class Args {
  public:
    Args(int argc, char **argv) {
        for (int i = 1; i < argc; ++i) {
            std::string k = argv[i];
            if (k.rfind("--", 0) != 0)
                throw std::invalid_argument("Expected --option");
            std::string v = "1";
            if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0)
                v = argv[++i];
            values_[k].push_back(v);
        }
    }
    void validate(std::initializer_list<const char *> allowed) const {
        std::set<std::string> a;
        for (auto k : allowed)
            a.insert(k);
        for (auto &kv : values_)
            if (!a.count(kv.first))
                throw std::invalid_argument("Unknown option: " + kv.first);
    }
    bool has(const std::string &k) const { return values_.count(k) != 0; }
    std::string get(const std::string &k, std::string def = "") const {
        auto i = values_.find(k);
        if (i == values_.end())
            return def;
        if (i->second.size() != 1)
            throw std::invalid_argument("Option repeated: " + k);
        return i->second[0];
    }
    std::vector<std::string> all(const std::string &k) const {
        auto i = values_.find(k);
        return i == values_.end() ? std::vector<std::string>{} : i->second;
    }

  private:
    std::map<std::string, std::vector<std::string>> values_;
};
inline std::string env(const std::string &name, bool required = true) {
    const char *v = std::getenv(name.c_str());
    if (!v || !*v) {
        if (required)
            throw std::invalid_argument("Required environment variable is missing: " + name);
        return {};
    }
    return v;
}
struct Endpoint {
    std::string host;
    std::uint16_t port;
};
inline Endpoint endpoint(const std::string &s) {
    std::string host, port;
    if (!s.empty() && s[0] == '[') {
        auto p = s.find(']');
        if (p == std::string::npos || p + 1 >= s.size() || s[p + 1] != ':')
            throw std::invalid_argument("Use [IPv6]:port");
        host = s.substr(1, p - 1);
        port = s.substr(p + 2);
    } else {
        auto p = s.rfind(':');
        if (p == std::string::npos || s.find(':') != p)
            throw std::invalid_argument("Use host:port or [IPv6]:port");
        host = s.substr(0, p);
        port = s.substr(p + 1);
    }
    if (host.empty())
        throw std::invalid_argument("Empty endpoint host");
    return {host, static_cast<std::uint16_t>(integer(port, 1, 65535))};
}
} // namespace p2p
