#include "consensus.h"

#include <openssl/evp.h>

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>

namespace xgtx_post_quantum {
namespace {
constexpr std::array<std::uint8_t, 4> output_magic{{'X', 'G', 'P', 'K'}};
constexpr std::array<std::uint8_t, 4> proof_magic{{'X', 'G', 'P', 'T'}};
constexpr std::uint8_t proof_set_version = 1;
constexpr std::size_t maximum_proofs = 64;
constexpr std::size_t maximum_proof_set_bytes = 512 * 1024;

bool add_overflows(std::size_t left, std::size_t right) noexcept {
  return right > std::numeric_limits<std::size_t>::max() - left;
}

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value));
  out.push_back(static_cast<std::uint8_t>(value >> 8));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8)
    out.push_back(static_cast<std::uint8_t>(value >> shift));
}

std::uint16_t read_u16(const std::vector<std::uint8_t>& in, std::size_t& at) {
  if (in.size() - at < 2) throw std::invalid_argument("truncated PQ proof count");
  const auto value = static_cast<std::uint16_t>(in[at]) |
                     (static_cast<std::uint16_t>(in[at + 1]) << 8);
  at += 2;
  return value;
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& in, std::size_t& at) {
  if (in.size() - at < 4) throw std::invalid_argument("truncated PQ proof field");
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8)
    value |= static_cast<std::uint32_t>(in[at++]) << shift;
  return value;
}
} // namespace

output_commitment commit_public_key(scheme algorithm,
                                    const std::vector<std::uint8_t>& public_key) {
  if (public_key.size() != parameters(algorithm).public_key_bytes)
    throw std::invalid_argument("wrong PQ public-key length for commitment");
  static const std::string domain{"XGTX-PQ-OUTPUT-KEY-V1\0", 22};
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  if (context == nullptr) throw std::runtime_error("SHA3-256 context allocation failed");
  output_commitment result{algorithm, {}};
  unsigned int digest_size = 0;
  const std::uint8_t algorithm_byte = static_cast<std::uint8_t>(algorithm);
  const bool ok = EVP_DigestInit_ex(context, EVP_sha3_256(), nullptr) == 1 &&
                  EVP_DigestUpdate(context, domain.data(), domain.size()) == 1 &&
                  EVP_DigestUpdate(context, &algorithm_byte, 1) == 1 &&
                  EVP_DigestUpdate(context, public_key.data(), public_key.size()) == 1 &&
                  EVP_DigestFinal_ex(context, result.digest.data(), &digest_size) == 1;
  EVP_MD_CTX_free(context);
  if (!ok || digest_size != result.digest.size())
    throw std::runtime_error("SHA3-256 public-key commitment failed");
  return result;
}

bool matches(const output_commitment& commitment,
             const std::vector<std::uint8_t>& public_key) noexcept {
  try {
    const auto candidate = commit_public_key(commitment.algorithm, public_key);
    // Fixed-length constant-time equality prevents this helper becoming a key oracle.
    unsigned difference = 0;
    for (std::size_t i = 0; i < candidate.digest.size(); ++i)
      difference |= candidate.digest[i] ^ commitment.digest[i];
    return difference == 0;
  } catch (...) {
    return false;
  }
}

std::vector<std::uint8_t> serialize(const output_commitment& value) {
  (void)parameters(value.algorithm);
  std::vector<std::uint8_t> result;
  result.reserve(38);
  result.insert(result.end(), output_magic.begin(), output_magic.end());
  result.push_back(output_commitment::format_version);
  result.push_back(static_cast<std::uint8_t>(value.algorithm));
  result.insert(result.end(), value.digest.begin(), value.digest.end());
  return result;
}

output_commitment parse_output_commitment(const std::vector<std::uint8_t>& bytes) {
  if (bytes.size() != 38) throw std::invalid_argument("wrong PQ output commitment size");
  if (!std::equal(output_magic.begin(), output_magic.end(), bytes.begin()))
    throw std::invalid_argument("wrong PQ output commitment magic");
  if (bytes[4] != output_commitment::format_version)
    throw std::invalid_argument("unsupported PQ output commitment version");
  output_commitment result;
  result.algorithm = static_cast<scheme>(bytes[5]);
  (void)parameters(result.algorithm);
  std::copy(bytes.begin() + 6, bytes.end(), result.digest.begin());
  return result;
}

std::vector<std::uint8_t> serialize_proof_set(
    const std::vector<indexed_authorization>& proofs) {
  if (proofs.empty() || proofs.size() > maximum_proofs)
    throw std::invalid_argument("invalid PQ proof count");
  std::vector<std::uint8_t> result;
  result.insert(result.end(), proof_magic.begin(), proof_magic.end());
  result.push_back(proof_set_version);
  append_u16(result, static_cast<std::uint16_t>(proofs.size()));
  std::uint32_t previous = 0;
  bool first = true;
  for (const auto& indexed : proofs) {
    if (!first && indexed.input_index <= previous)
      throw std::invalid_argument("PQ proof indexes are not strictly increasing");
    first = false;
    previous = indexed.input_index;
    const auto encoded = serialize(indexed.proof);
    if (encoded.size() > std::numeric_limits<std::uint32_t>::max())
      throw std::invalid_argument("PQ proof too large");
    append_u32(result, indexed.input_index);
    append_u32(result, static_cast<std::uint32_t>(encoded.size()));
    result.insert(result.end(), encoded.begin(), encoded.end());
    if (result.size() > maximum_proof_set_bytes)
      throw std::invalid_argument("PQ proof set too large");
  }
  return result;
}

std::vector<indexed_authorization> parse_proof_set(
    const std::vector<std::uint8_t>& bytes) {
  if (bytes.size() < 7 || bytes.size() > maximum_proof_set_bytes)
    throw std::invalid_argument("invalid PQ proof-set size");
  if (!std::equal(proof_magic.begin(), proof_magic.end(), bytes.begin()))
    throw std::invalid_argument("wrong PQ proof-set magic");
  if (bytes[4] != proof_set_version)
    throw std::invalid_argument("unsupported PQ proof-set version");
  std::size_t at = 5;
  const auto count = read_u16(bytes, at);
  if (count == 0 || count > maximum_proofs)
    throw std::invalid_argument("invalid PQ proof count");
  std::vector<indexed_authorization> result;
  result.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    const auto input_index = read_u32(bytes, at);
    const auto proof_size = read_u32(bytes, at);
    if (proof_size > bytes.size() - at)
      throw std::invalid_argument("truncated PQ proof");
    if (!result.empty() && input_index <= result.back().input_index)
      throw std::invalid_argument("PQ proof indexes are not strictly increasing");
    std::vector<std::uint8_t> encoded(bytes.begin() + at, bytes.begin() + at + proof_size);
    at += proof_size;
    result.push_back({input_index, parse(encoded)});
  }
  if (at != bytes.size()) throw std::invalid_argument("trailing PQ proof-set data");
  return result;
}

void verification_limits::validate() const {
  if (max_authorizations_per_transaction == 0 ||
      max_authorizations_per_block < max_authorizations_per_transaction ||
      max_authorization_bytes_per_transaction == 0 ||
      max_authorization_bytes_per_block < max_authorization_bytes_per_transaction)
    throw std::invalid_argument("invalid PQ verification limits");
}

verification_budget::verification_budget(verification_limits limits) : limits_(limits) {
  limits_.validate();
}

bool verification_budget::admit_transaction(
    const std::vector<std::size_t>& authorization_sizes) noexcept {
  if (authorization_sizes.empty() ||
      authorization_sizes.size() > limits_.max_authorizations_per_transaction ||
      add_overflows(used_authorizations_, authorization_sizes.size()) ||
      used_authorizations_ + authorization_sizes.size() > limits_.max_authorizations_per_block)
    return false;
  std::size_t transaction_bytes = 0;
  for (const auto size : authorization_sizes) {
    if (size == 0 || add_overflows(transaction_bytes, size)) return false;
    transaction_bytes += size;
  }
  if (transaction_bytes > limits_.max_authorization_bytes_per_transaction ||
      add_overflows(used_bytes_, transaction_bytes) ||
      used_bytes_ + transaction_bytes > limits_.max_authorization_bytes_per_block)
    return false;
  used_authorizations_ += authorization_sizes.size();
  used_bytes_ += transaction_bytes;
  return true;
}

transparent_input_mode classify_transparent_input(
    std::size_t ring_members,
    std::size_t protected_members,
    bool has_proof) noexcept {
  constexpr std::size_t migration_ring_size = 16;
  if (ring_members == migration_ring_size && protected_members == 0 && !has_proof)
    return transparent_input_mode::legacy_migration;
  if (ring_members == 1 && protected_members == 1 && has_proof)
    return transparent_input_mode::protected_spend;
  return transparent_input_mode::invalid;
}

validation_result validate_spend_proofs(
    std::uint64_t height,
    const activation_policy& policy,
    const std::array<std::uint8_t, 32>& genesis_hash,
    const std::array<std::uint8_t, 32>& transaction_prefix_hash,
    const std::vector<spent_output_context>& inputs,
    const std::vector<indexed_authorization>& proofs,
    const verifier& implementation,
    verification_budget& block_budget) noexcept {
  try {
    policy.validate();
    if (!policy.permits_hybrid(height))
      return proofs.empty() ? validation_result::valid
                            : validation_result::hybrid_not_yet_permitted;
    if (policy.requires_hybrid(height) && proofs.size() != inputs.size())
      return validation_result::missing_required_proof;
    if (proofs.empty()) return validation_result::valid;

    std::vector<std::size_t> sizes;
    sizes.reserve(proofs.size());
    for (const auto& indexed : proofs) sizes.push_back(serialize(indexed.proof).size());
    auto candidate_budget = block_budget;
    if (!candidate_budget.admit_transaction(sizes))
      return validation_result::verification_budget_exceeded;

    std::uint32_t previous = 0;
    bool first = true;
    for (const auto& indexed : proofs) {
      if ((!first && indexed.input_index <= previous) || indexed.input_index >= inputs.size())
        return validation_result::input_index_out_of_range;
      first = false;
      previous = indexed.input_index;
      const auto& context = inputs[indexed.input_index];
      if (context.pq_key.algorithm != indexed.proof.algorithm)
        return validation_result::algorithm_mismatch;
      if (!matches(context.pq_key, indexed.proof.public_key))
        return validation_result::public_key_commitment_mismatch;
      if (context.classic_authorization_hash != indexed.proof.classic_authorization_hash)
        return validation_result::classic_authorization_mismatch;
      if (!verify_hybrid(indexed.proof, genesis_hash, transaction_prefix_hash,
                         implementation))
        return validation_result::invalid_signature;
    }
    block_budget = candidate_budget;
    return validation_result::valid;
  } catch (...) {
    return validation_result::invalid_signature;
  }
}

} // namespace xgtx_post_quantum
