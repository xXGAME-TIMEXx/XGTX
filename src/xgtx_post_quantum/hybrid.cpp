#include "hybrid.h"

#include <algorithm>
#include <limits>
#include <string>

namespace xgtx_post_quantum {
namespace {

constexpr std::array<std::uint8_t, 4> magic{{'X', 'G', 'P', 'Q'}};

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value));
  out.push_back(static_cast<std::uint8_t>(value >> 8));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8)
    out.push_back(static_cast<std::uint8_t>(value >> shift));
}

std::uint16_t read_u16(const std::vector<std::uint8_t>& in, std::size_t& at) {
  if (in.size() - at < 2) throw std::invalid_argument("truncated PQ length");
  const auto value = static_cast<std::uint16_t>(in[at]) |
                     (static_cast<std::uint16_t>(in[at + 1]) << 8);
  at += 2;
  return value;
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& in, std::size_t& at) {
  if (in.size() - at < 4) throw std::invalid_argument("truncated PQ length");
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8)
    value |= static_cast<std::uint32_t>(in[at++]) << shift;
  return value;
}

void validate_public_shape(const authorization& value) {
  const auto expected = parameters(value.algorithm);
  if (value.public_key.size() != expected.public_key_bytes)
    throw std::invalid_argument("wrong PQ public-key length");
}

void validate_shape(const authorization& value) {
  validate_public_shape(value);
  const auto expected = parameters(value.algorithm);
  if (value.signature.size() != expected.signature_bytes)
    throw std::invalid_argument("wrong PQ signature length");
}

} // namespace

scheme_parameters parameters(scheme value) {
  switch (value) {
    case scheme::ml_dsa_65: return {1952, 4032, 3309};
    case scheme::slh_dsa_sha2_128s: return {32, 64, 7856};
  }
  throw std::invalid_argument("unknown PQ signature scheme");
}

void activation_policy::validate() const {
  if (required_height < optional_height)
    throw std::invalid_argument("PQ required height precedes optional height");
}

bool activation_policy::permits_hybrid(std::uint64_t height) const noexcept {
  return height >= optional_height;
}

bool activation_policy::requires_hybrid(std::uint64_t height) const noexcept {
  return height >= required_height;
}

std::vector<std::uint8_t> serialize(const authorization& value) {
  validate_shape(value);
  if (value.public_key.size() > std::numeric_limits<std::uint16_t>::max() ||
      value.signature.size() > std::numeric_limits<std::uint32_t>::max())
    throw std::invalid_argument("PQ authorization cannot be encoded");

  std::vector<std::uint8_t> out;
  out.reserve(44 + value.public_key.size() + value.signature.size());
  out.insert(out.end(), magic.begin(), magic.end());
  out.push_back(authorization::format_version);
  out.push_back(static_cast<std::uint8_t>(value.algorithm));
  append_u16(out, static_cast<std::uint16_t>(value.public_key.size()));
  append_u32(out, static_cast<std::uint32_t>(value.signature.size()));
  out.insert(out.end(), value.classic_authorization_hash.begin(),
             value.classic_authorization_hash.end());
  out.insert(out.end(), value.public_key.begin(), value.public_key.end());
  out.insert(out.end(), value.signature.begin(), value.signature.end());
  return out;
}

authorization parse(const std::vector<std::uint8_t>& bytes) {
  constexpr std::size_t fixed_size = 4 + 1 + 1 + 2 + 4 + 32;
  if (bytes.size() < fixed_size) throw std::invalid_argument("truncated PQ authorization");
  if (!std::equal(magic.begin(), magic.end(), bytes.begin()))
    throw std::invalid_argument("wrong PQ authorization magic");
  std::size_t at = magic.size();
  if (bytes[at++] != authorization::format_version)
    throw std::invalid_argument("unsupported PQ authorization version");

  authorization result;
  result.algorithm = static_cast<scheme>(bytes[at++]);
  const auto expected = parameters(result.algorithm);
  const auto public_key_size = read_u16(bytes, at);
  const auto signature_size = read_u32(bytes, at);
  if (public_key_size != expected.public_key_bytes ||
      signature_size != expected.signature_bytes)
    throw std::invalid_argument("non-canonical PQ authorization lengths");
  if (bytes.size() - at != 32 + public_key_size + signature_size)
    throw std::invalid_argument("truncated or trailing PQ authorization data");
  std::copy_n(bytes.begin() + at, 32, result.classic_authorization_hash.begin());
  at += 32;
  result.public_key.assign(bytes.begin() + at, bytes.begin() + at + public_key_size);
  at += public_key_size;
  result.signature.assign(bytes.begin() + at, bytes.end());
  return result;
}

std::vector<std::uint8_t> signing_transcript(
    const std::array<std::uint8_t, 32>& genesis_hash,
    const std::array<std::uint8_t, 32>& transaction_prefix_hash,
    const authorization& value) {
  validate_public_shape(value);
  static const std::string domain{"XGTX-HYBRID-AUTH-V1\0", 20};
  std::vector<std::uint8_t> out(domain.begin(), domain.end());
  out.reserve(out.size() + 97 + value.public_key.size());
  out.insert(out.end(), genesis_hash.begin(), genesis_hash.end());
  out.insert(out.end(), transaction_prefix_hash.begin(), transaction_prefix_hash.end());
  out.insert(out.end(), value.classic_authorization_hash.begin(),
             value.classic_authorization_hash.end());
  out.push_back(static_cast<std::uint8_t>(value.algorithm));
  out.insert(out.end(), value.public_key.begin(), value.public_key.end());
  return out;
}

bool verify_hybrid(const authorization& value,
                   const std::array<std::uint8_t, 32>& genesis_hash,
                   const std::array<std::uint8_t, 32>& transaction_prefix_hash,
                   const verifier& implementation) {
  try {
    validate_shape(value);
    return implementation.verify(value.algorithm, value.public_key,
                                 signing_transcript(genesis_hash, transaction_prefix_hash, value),
                                 value.signature);
  } catch (const std::invalid_argument&) {
    return false;
  }
}

} // namespace xgtx_post_quantum
