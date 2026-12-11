#include "consensus.h"
#include "openssl_provider.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

using namespace xgtx_post_quantum;

namespace {
using clock_type = std::chrono::steady_clock;
template <typename Action> std::int64_t elapsed_us(Action&& action) {
  const auto start = clock_type::now();
  action();
  return std::chrono::duration_cast<std::chrono::microseconds>(
      clock_type::now() - start).count();
}
}

int main() {
  openssl_signer signer;
  openssl_verifier verifier;
  if (!signer.supports(scheme::ml_dsa_65)) {
    std::cerr << "OpenSSL ML-DSA-65 provider unavailable\n";
    return 2;
  }
  constexpr std::size_t keygen_iterations = 3;
  constexpr std::size_t operation_iterations = 20;
  std::int64_t keygen_us = 0;
  key_pair key;
  for (std::size_t i = 0; i < keygen_iterations; ++i)
    keygen_us += elapsed_us([&] { key = signer.generate(scheme::ml_dsa_65); });
  std::vector<std::uint8_t> message(256, 0x58);
  std::vector<std::uint8_t> signature;
  std::int64_t sign_us = 0;
  for (std::size_t i = 0; i < operation_iterations; ++i) {
    message[0] = static_cast<std::uint8_t>(i);
    sign_us += elapsed_us([&] { signature = signer.sign(key, message); });
  }
  std::int64_t verify_us = 0;
  for (std::size_t i = 0; i < operation_iterations; ++i)
    verify_us += elapsed_us([&] {
      if (!verifier.verify(scheme::ml_dsa_65, key.public_key, message, signature))
        std::abort();
    });
  authorization proof{scheme::ml_dsa_65, {}, key.public_key, signature};
  std::cout << "{\n"
            << "  \"algorithm\": \"ML-DSA-65\",\n"
            << "  \"public_key_bytes\": " << key.public_key.size() << ",\n"
            << "  \"signature_bytes\": " << signature.size() << ",\n"
            << "  \"authorization_bytes\": " << serialize(proof).size() << ",\n"
            << "  \"single_proof_set_bytes\": "
            << serialize_proof_set({{0, proof}}).size() << ",\n"
            << "  \"keygen_mean_us\": " << keygen_us / keygen_iterations << ",\n"
            << "  \"sign_mean_us\": " << sign_us / operation_iterations << ",\n"
            << "  \"verify_mean_us\": " << verify_us / operation_iterations << "\n"
            << "}\n";
  return 0;
}
