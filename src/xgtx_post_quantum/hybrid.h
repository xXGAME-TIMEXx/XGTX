#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace xgtx_post_quantum {

enum class scheme : std::uint8_t {
  ml_dsa_65 = 1,
  slh_dsa_sha2_128s = 2,
};

struct scheme_parameters {
  std::size_t public_key_bytes;
  std::size_t private_key_bytes;
  std::size_t signature_bytes;
};

scheme_parameters parameters(scheme value);

struct activation_policy {
  std::uint64_t optional_height;
  std::uint64_t required_height;

  void validate() const;
  bool permits_hybrid(std::uint64_t height) const noexcept;
  bool requires_hybrid(std::uint64_t height) const noexcept;
};

struct authorization {
  static constexpr std::uint8_t format_version = 1;

  scheme algorithm;
  std::array<std::uint8_t, 32> classic_authorization_hash{};
  std::vector<std::uint8_t> public_key;
  std::vector<std::uint8_t> signature;
};

// Consensus encoding for the post-quantum portion of a hybrid spend. This is
// intentionally not tx_extra: standardized PQ signatures exceed XGTX's
// existing tx_extra admission limit and need a weight-accounted tx field.
std::vector<std::uint8_t> serialize(const authorization& value);
authorization parse(const std::vector<std::uint8_t>& bytes);

// Returns the exact, domain-separated message that the PQ signature covers.
// The classic authorization hash binds the new signature to the existing
// RingCT/CLSAG authorization instead of creating an independent spend path.
std::vector<std::uint8_t> signing_transcript(
    const std::array<std::uint8_t, 32>& genesis_hash,
    const std::array<std::uint8_t, 32>& transaction_prefix_hash,
    const authorization& value);

class verifier {
public:
  virtual ~verifier() = default;
  virtual bool verify(scheme algorithm,
                      const std::vector<std::uint8_t>& public_key,
                      const std::vector<std::uint8_t>& message,
                      const std::vector<std::uint8_t>& signature) const = 0;
};

bool verify_hybrid(const authorization& value,
                   const std::array<std::uint8_t, 32>& genesis_hash,
                   const std::array<std::uint8_t, 32>& transaction_prefix_hash,
                   const verifier& implementation);

} // namespace xgtx_post_quantum
