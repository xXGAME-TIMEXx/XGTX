#pragma once

#include "hybrid.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace xgtx_post_quantum {

struct output_commitment {
  static constexpr std::uint8_t format_version = 1;
  scheme algorithm;
  std::array<std::uint8_t, 32> digest{};
};

// SHA3-256(domain || algorithm || canonical public key). The 256-bit digest
// retains 128-bit generic collision resistance against quantum search.
output_commitment commit_public_key(scheme algorithm,
                                    const std::vector<std::uint8_t>& public_key);
bool matches(const output_commitment& commitment,
             const std::vector<std::uint8_t>& public_key) noexcept;
std::vector<std::uint8_t> serialize(const output_commitment& value);
output_commitment parse_output_commitment(const std::vector<std::uint8_t>& bytes);

struct indexed_authorization {
  std::uint32_t input_index;
  authorization proof;
};

// Canonical payload for a future weight-accounted transaction field. Input
// indexes must be unique and strictly increasing.
std::vector<std::uint8_t> serialize_proof_set(
    const std::vector<indexed_authorization>& proofs);
std::vector<indexed_authorization> parse_proof_set(
    const std::vector<std::uint8_t>& bytes);

struct verification_limits {
  std::size_t max_authorizations_per_transaction = 64;
  std::size_t max_authorizations_per_block = 512;
  std::size_t max_authorization_bytes_per_transaction = 512 * 1024;
  std::size_t max_authorization_bytes_per_block = 4 * 1024 * 1024;

  void validate() const;
};

class verification_budget {
public:
  explicit verification_budget(verification_limits limits);
  bool admit_transaction(const std::vector<std::size_t>& authorization_sizes) noexcept;
  std::size_t used_authorizations() const noexcept { return used_authorizations_; }
  std::size_t used_bytes() const noexcept { return used_bytes_; }

private:
  verification_limits limits_;
  std::size_t used_authorizations_ = 0;
  std::size_t used_bytes_ = 0;
};

} // namespace xgtx_post_quantum
