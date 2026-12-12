#pragma once

#include "hybrid.h"

namespace xgtx_post_quantum {

struct key_pair {
  scheme algorithm = scheme::ml_dsa_65;
  std::vector<std::uint8_t> public_key;
  std::vector<std::uint8_t> private_key;

  key_pair() = default;
  key_pair(scheme algorithm, std::vector<std::uint8_t> public_key,
           std::vector<std::uint8_t> private_key);
  key_pair(const key_pair&) = default;
  key_pair(key_pair&&) noexcept = default;
  key_pair& operator=(const key_pair& other);
  key_pair& operator=(key_pair&& other) noexcept;
  ~key_pair();
};

// Consensus callers should construct this only after startup self-tests pass.
// OpenSSL 3.5+ supplies the standardized ML-DSA and SLH-DSA implementations.
class openssl_verifier final : public verifier {
public:
  bool supports(scheme algorithm) const noexcept;
  bool verify(scheme algorithm,
              const std::vector<std::uint8_t>& public_key,
              const std::vector<std::uint8_t>& message,
              const std::vector<std::uint8_t>& signature) const override;
  bool verify_with_context(scheme algorithm,
                           const std::vector<std::uint8_t>& public_key,
                           const std::vector<std::uint8_t>& message,
                           const std::vector<std::uint8_t>& signature,
                           const std::vector<std::uint8_t>& context_string) const;
};

class openssl_signer {
public:
  bool supports(scheme algorithm) const noexcept;
  key_pair generate(scheme algorithm) const;
  std::vector<std::uint8_t> sign(const key_pair& key,
                                 const std::vector<std::uint8_t>& message) const;
};

// Exercises keygen, signing, valid verification and tamper rejection. Nodes
// must fail closed if this returns false before enabling a PQ protocol version.
bool provider_self_test() noexcept;

} // namespace xgtx_post_quantum
