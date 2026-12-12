#include "transparent.h"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace xgtx_post_quantum {
namespace {
constexpr std::array<std::uint8_t, 4> magic{{'X', 'T', 'P', 'Q'}};
}

std::vector<std::uint8_t> serialize(const transparent_address& value) {
  const auto commitment = serialize(value.key_commitment);
  std::vector<std::uint8_t> result;
  result.reserve(5 + commitment.size());
  result.insert(result.end(), magic.begin(), magic.end());
  result.push_back(transparent_address::format_version);
  result.insert(result.end(), commitment.begin(), commitment.end());
  return result;
}

transparent_address parse_transparent_address(const std::vector<std::uint8_t>& bytes) {
  if (bytes.size() != 43) throw std::invalid_argument("wrong transparent PQ address size");
  if (!std::equal(magic.begin(), magic.end(), bytes.begin()))
    throw std::invalid_argument("wrong transparent PQ address magic");
  if (bytes[4] != transparent_address::format_version)
    throw std::invalid_argument("unsupported transparent PQ address version");
  return {parse_output_commitment(
      std::vector<std::uint8_t>(bytes.begin() + 5, bytes.end()))};
}

std::string diagnostic_address(const transparent_address& value) {
  const auto bytes = serialize(value);
  std::ostringstream out;
  out << "XGTX-TPQ1-" << std::hex << std::setfill('0');
  for (const auto byte : bytes) out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

} // namespace xgtx_post_quantum
