#pragma once

#include "consensus.h"

#include <string>
#include <vector>

namespace xgtx_post_quantum {

// Opt-in output address whose eventual spend is public. It contains only a
// commitment, not the multi-kilobyte ML-DSA public key.
struct transparent_address {
  static constexpr std::uint8_t format_version = 1;
  output_commitment key_commitment;
};

std::vector<std::uint8_t> serialize(const transparent_address& value);
transparent_address parse_transparent_address(const std::vector<std::uint8_t>& bytes);
std::string diagnostic_address(const transparent_address& value);

enum class privacy_class : std::uint8_t { transparent_post_quantum = 1 };

constexpr privacy_class authorization_privacy(const authorization&) noexcept {
  return privacy_class::transparent_post_quantum;
}

} // namespace xgtx_post_quantum
