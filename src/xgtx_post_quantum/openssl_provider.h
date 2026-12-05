#pragma once

#include "hybrid.h"

namespace xgtx_post_quantum {

// Consensus callers should construct this only after startup self-tests pass.
// OpenSSL 3.5+ supplies the standardized ML-DSA and SLH-DSA implementations.
class openssl_verifier final : public verifier {
public:
  bool supports(scheme algorithm) const noexcept;
  bool verify(scheme algorithm,
              const std::vector<std::uint8_t>& public_key,
              const std::vector<std::uint8_t>& message,
              const std::vector<std::uint8_t>& signature) const override;
};

} // namespace xgtx_post_quantum
