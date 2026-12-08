#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
namespace p2p {
inline void put_u16(std::vector<std::uint8_t> &b, std::uint16_t n) {
    b.push_back(static_cast<std::uint8_t>(n >> 8));
    b.push_back(static_cast<std::uint8_t>(n));
}
inline void put_u32(std::vector<std::uint8_t> &b, std::uint32_t n) {
    for (int i = 3; i >= 0; --i)
        b.push_back(static_cast<std::uint8_t>(n >> (8 * i)));
}
class WireReader {
  public:
    explicit WireReader(const std::vector<std::uint8_t> &b) : b_(b) {}
    std::uint8_t u8() {
        need(1);
        return b_[pos_++];
    }
    std::uint16_t u16() {
        auto a = u8();
        return static_cast<std::uint16_t>((a << 8) | u8());
    }
    std::uint32_t u32() {
        std::uint32_t n = 0;
        for (int i = 0; i < 4; ++i)
            n = (n << 8) | u8();
        return n;
    }
    std::string text(std::size_t limit) {
        auto n = u16();
        if (n > limit)
            throw std::runtime_error("Wire string limit");
        need(n);
        std::string s(b_.begin() + pos_, b_.begin() + pos_ + n);
        pos_ += n;
        if (s.find('\0') != std::string::npos)
            throw std::runtime_error("NUL in protocol string");
        return s;
    }
    void done() const {
        if (pos_ != b_.size())
            throw std::runtime_error("Trailing protocol bytes");
    }

  private:
    void need(std::size_t n) const {
        if (n > b_.size() - pos_)
            throw std::runtime_error("Truncated protocol frame");
    }
    const std::vector<std::uint8_t> &b_;
    std::size_t pos_ = 0;
};
inline void put_text(std::vector<std::uint8_t> &b, std::string_view s, std::size_t limit) {
    if (s.size() > limit || s.size() > 65535 || s.find('\0') != std::string_view::npos)
        throw std::invalid_argument("Protocol string limit");
    put_u16(b, static_cast<std::uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}
} // namespace p2p
