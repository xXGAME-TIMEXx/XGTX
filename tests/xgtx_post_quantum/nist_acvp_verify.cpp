#include "openssl_provider.h"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
std::vector<std::uint8_t> decode_hex(const std::string& text) {
  if (text.size() % 2) throw std::invalid_argument("odd hex length");
  std::vector<std::uint8_t> out;
  out.reserve(text.size() / 2);
  const auto digit = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::invalid_argument("invalid hex");
  };
  for (std::size_t i = 0; i < text.size(); i += 2)
    out.push_back(static_cast<std::uint8_t>((digit(text[i]) << 4) | digit(text[i + 1])));
  return out;
}
} // namespace

int main(int argc, char** argv) {
  try {
  {
    if (argc != 4) throw std::invalid_argument("usage: verifier PK MESSAGE SIGNATURE");
    xgtx_post_quantum::openssl_verifier verifier;
    if (!verifier.supports(xgtx_post_quantum::scheme::ml_dsa_65))
      throw std::runtime_error("OpenSSL ML-DSA-65 provider unavailable");
    const bool valid = verifier.verify(xgtx_post_quantum::scheme::ml_dsa_65,
                                       decode_hex(argv[1]), decode_hex(argv[2]),
                                       decode_hex(argv[3]));
    std::cout << (valid ? "valid\n" : "invalid\n");
    return valid ? 0 : 1;
  }
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 2;
  }
}
