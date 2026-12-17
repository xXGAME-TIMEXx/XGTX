#include "hybrid.h"
#include "consensus.h"
#include "openssl_provider.h"
#include "transparent.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <cstdlib>
#include <chrono>
#include <functional>
#include <iostream>
#include <limits>

using namespace xgtx_post_quantum;

namespace {
void check(bool condition, const char* message) {
  if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}

void rejects(const std::function<void()>& action, const char* message) {
  try { action(); } catch (const std::invalid_argument&) { return; }
  check(false, message);
}

authorization sample(scheme algorithm) {
  authorization value;
  value.algorithm = algorithm;
  const auto sizes = parameters(algorithm);
  value.public_key.assign(sizes.public_key_bytes, 0x42);
  value.signature.assign(sizes.signature_bytes, 0x24);
  value.classic_authorization_hash.fill(0x11);
  return value;
}

class recording_verifier final : public verifier {
public:
  mutable std::vector<std::uint8_t> message;
  bool answer = true;
  bool verify(scheme, const std::vector<std::uint8_t>&,
              const std::vector<std::uint8_t>& candidate,
              const std::vector<std::uint8_t>&) const override {
    message = candidate;
    return answer;
  }
};

class accepting_verifier final : public verifier {
public:
  bool verify(scheme, const std::vector<std::uint8_t>&,
              const std::vector<std::uint8_t>&,
              const std::vector<std::uint8_t>&) const override { return true; }
};

class rejecting_verifier final : public verifier {
public:
  bool verify(scheme, const std::vector<std::uint8_t>&,
              const std::vector<std::uint8_t>&,
              const std::vector<std::uint8_t>&) const override { return false; }
};

void real_provider_round_trip() {
  openssl_signer signer;
  if (!signer.supports(scheme::ml_dsa_65)) {
    check(std::getenv("XGTX_REQUIRE_PQ_PROVIDER") == nullptr,
          "required OpenSSL ML-DSA-65 provider unavailable");
    std::cout << "OpenSSL ML-DSA-65 unavailable; provider integration test skipped\n";
    return;
  }
  const auto key = signer.generate(scheme::ml_dsa_65);
  auto value = sample(scheme::ml_dsa_65);
  value.public_key = key.public_key;
  std::array<std::uint8_t, 32> genesis{}; genesis.fill(3);
  std::array<std::uint8_t, 32> prefix{}; prefix.fill(7);
  const auto message = signing_transcript(genesis, prefix, value);
  auto unsigned_value = value;
  unsigned_value.signature.clear();
  check(signing_transcript(genesis, prefix, unsigned_value) == message,
        "signing transcript is available before signature creation");
  rejects([&] { (void)serialize(unsigned_value); },
          "incomplete authorization cannot be serialized");

  value.signature = signer.sign(key, message);

  openssl_verifier provider;
  check(provider.supports(scheme::ml_dsa_65), "ML-DSA verifier supported");
  check(verify_hybrid(value, genesis, prefix, provider), "real ML-DSA signature accepted");
  value.signature[0] ^= 1;
  check(!verify_hybrid(value, genesis, prefix, provider), "tampered ML-DSA signature rejected");
  value.signature[0] ^= 1;
  prefix[0] ^= 1;
  check(!verify_hybrid(value, genesis, prefix, provider), "wrong transcript rejected");
  check(provider_self_test(), "provider startup self-test passed");

  const auto commitment = commit_public_key(value.algorithm, value.public_key);
  check(matches(commitment, value.public_key), "output key commitment matches");
  auto substitute = value.public_key; substitute[0] ^= 1;
  check(!matches(commitment, substitute), "substituted PQ key rejected");
  transparent_address address{commitment};
  const auto address_bytes = serialize(address);
  const auto decoded_address = parse_transparent_address(address_bytes);
  check(decoded_address.key_commitment.digest == commitment.digest,
        "transparent PQ address round trip");
  check(diagnostic_address(address).find("XGTX-TPQ1-") == 0,
        "transparent address cannot be confused with private address");
  check(authorization_privacy(value) == privacy_class::transparent_post_quantum,
        "PQ authorization is explicitly classified transparent");
  const auto encoded_commitment = serialize(commitment);
  const auto decoded_commitment = parse_output_commitment(encoded_commitment);
  check(decoded_commitment.digest == commitment.digest, "output commitment round trip");
  auto trailing_commitment = encoded_commitment; trailing_commitment.push_back(0);
  rejects([&] { (void)parse_output_commitment(trailing_commitment); },
          "non-canonical output commitment rejected");
}
} // namespace

int main() {
  for (const auto algorithm : {scheme::ml_dsa_65, scheme::slh_dsa_sha2_128s}) {
    const auto original = sample(algorithm);
    const auto encoded = serialize(original);
    const auto decoded = parse(encoded);
    check(decoded.algorithm == algorithm, "scheme round trip");
    check(decoded.public_key == original.public_key, "public key round trip");
    check(decoded.signature == original.signature, "signature round trip");

    auto trailing = encoded; trailing.push_back(0);
    rejects([&] { (void)parse(trailing); }, "trailing data rejected");
    auto wrong_length = encoded; wrong_length[6] ^= 1;
    rejects([&] { (void)parse(wrong_length); }, "non-canonical length rejected");
  }

  rejects([] { (void)parameters(static_cast<scheme>(99)); }, "unknown scheme rejected");
  activation_policy policy{100, 200}; policy.validate();
  check(!policy.permits_hybrid(99) && policy.permits_hybrid(100), "optional boundary");
  check(!policy.requires_hybrid(199) && policy.requires_hybrid(200), "required boundary");
  rejects([] { activation_policy{200, 100}.validate(); }, "invalid policy rejected");

  auto value = sample(scheme::ml_dsa_65);
  std::array<std::uint8_t, 32> genesis{}; genesis.fill(3);
  std::array<std::uint8_t, 32> prefix{}; prefix.fill(7);
  recording_verifier implementation;
  check(verify_hybrid(value, genesis, prefix, implementation), "provider result accepted");
  const auto first = implementation.message;
  prefix[0] ^= 1;
  check(verify_hybrid(value, genesis, prefix, implementation), "changed transcript verified");
  check(first != implementation.message, "transaction prefix is bound");
  value.classic_authorization_hash[0] ^= 1;
  const auto before = implementation.message;
  check(verify_hybrid(value, genesis, prefix, implementation), "classic binding verified");
  check(before != implementation.message, "classic authorization is bound");

  real_provider_round_trip();

  verification_limits limits;
  limits.max_authorizations_per_transaction = 2;
  limits.max_authorizations_per_block = 3;
  limits.max_authorization_bytes_per_transaction = 10;
  limits.max_authorization_bytes_per_block = 15;
  verification_budget budget{limits};
  check(budget.admit_transaction({4, 5}), "transaction within PQ budget admitted");
  check(!budget.admit_transaction({1, 1, 1}), "per-transaction count enforced");
  check(!budget.admit_transaction({7}), "block byte budget enforced");
  check(budget.admit_transaction({6}), "remaining block budget admitted");
  check(!budget.admit_transaction({1}), "block count limit enforced");
  check(budget.used_authorizations() == 3 && budget.used_bytes() == 15,
        "rejected transactions do not consume budget");

  verification_limits overflow_limits;
  overflow_limits.max_authorizations_per_transaction = 2;
  overflow_limits.max_authorizations_per_block = 2;
  overflow_limits.max_authorization_bytes_per_transaction =
      std::numeric_limits<std::size_t>::max();
  overflow_limits.max_authorization_bytes_per_block =
      std::numeric_limits<std::size_t>::max();
  verification_budget overflow_budget{overflow_limits};
  check(!overflow_budget.admit_transaction(
            {std::numeric_limits<std::size_t>::max(), 1}),
        "authorization-size addition overflow rejected");
  check(overflow_budget.used_authorizations() == 0 && overflow_budget.used_bytes() == 0,
        "overflow rejection does not consume budget");

  check(classify_transparent_input(16, 0, false) ==
            transparent_input_mode::legacy_migration,
        "legacy-only migration ring accepted");
  check(classify_transparent_input(1, 1, true) ==
            transparent_input_mode::protected_spend,
        "single-member protected spend accepted");
  check(classify_transparent_input(16, 1, false) == transparent_input_mode::invalid,
        "migration ring with protected decoy rejected");
  check(classify_transparent_input(2, 1, true) == transparent_input_mode::invalid,
        "ambiguous protected ring rejected");
  check(classify_transparent_input(16, 0, true) == transparent_input_mode::invalid,
        "legacy input with unrelated proof rejected");

  std::vector<indexed_authorization> proofs{
      {0, sample(scheme::ml_dsa_65)}, {3, sample(scheme::slh_dsa_sha2_128s)}};
  const auto proof_bytes = serialize_proof_set(proofs);
  const auto decoded_proofs = parse_proof_set(proof_bytes);
  check(decoded_proofs.size() == 2 && decoded_proofs[0].input_index == 0 &&
            decoded_proofs[1].input_index == 3,
        "indexed proof set round trip");
  auto duplicate = proofs; duplicate[1].input_index = 0;
  rejects([&] { (void)serialize_proof_set(duplicate); }, "duplicate input proof rejected");
  auto proof_trailing = proof_bytes; proof_trailing.push_back(0);
  rejects([&] { (void)parse_proof_set(proof_trailing); }, "proof-set trailing data rejected");

  auto proof = sample(scheme::ml_dsa_65);
  spent_output_context spent{commit_public_key(proof.algorithm, proof.public_key),
                             proof.classic_authorization_hash};
  activation_policy staged{100, 200};
  verification_limits generous;
  verification_budget consensus_budget{generous};
  accepting_verifier accept;
  std::array<std::uint8_t, 32> chain{};
  std::array<std::uint8_t, 32> tx_prefix{};
  check(validate_spend_proofs(99, staged, chain, tx_prefix, {spent}, {}, accept,
                              consensus_budget) == validation_result::valid,
        "legacy spend valid before optional height");
  check(validate_spend_proofs(99, staged, chain, tx_prefix, {spent}, {{0, proof}}, accept,
                              consensus_budget) == validation_result::hybrid_not_yet_permitted,
        "hybrid proof rejected before optional height");
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {}, accept,
                              consensus_budget) == validation_result::missing_required_proof,
        "proof required at enforcement height");
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {{0, proof}}, accept,
                              consensus_budget) == validation_result::valid,
        "bound proof accepted at enforcement height");
  auto substituted_proof = proof; substituted_proof.public_key[0] ^= 1;
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent},
                              {{0, substituted_proof}}, accept, consensus_budget) ==
            validation_result::public_key_commitment_mismatch,
        "consensus adapter rejects substituted key");
  auto wrong_classic = proof; wrong_classic.classic_authorization_hash[0] ^= 1;
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {{0, wrong_classic}},
                              accept, consensus_budget) ==
            validation_result::classic_authorization_mismatch,
        "consensus adapter rejects wrong classic authorization");

  verification_budget out_of_range_budget{generous};
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {{1, proof}},
                              accept, out_of_range_budget) ==
            validation_result::input_index_out_of_range,
        "consensus adapter rejects out-of-range proof index");
  auto wrong_algorithm = sample(scheme::slh_dsa_sha2_128s);
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent},
                              {{0, wrong_algorithm}}, accept, out_of_range_budget) ==
            validation_result::algorithm_mismatch,
        "consensus adapter rejects algorithm substitution");
  rejecting_verifier reject_signature;
  verification_budget invalid_signature_budget{generous};
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {{0, proof}},
                              reject_signature, invalid_signature_budget) ==
            validation_result::invalid_signature,
        "consensus adapter rejects invalid signature");

  verification_limits starved_limits;
  starved_limits.max_authorizations_per_transaction = 1;
  starved_limits.max_authorizations_per_block = 1;
  starved_limits.max_authorization_bytes_per_transaction = 1;
  starved_limits.max_authorization_bytes_per_block = 1;
  verification_budget starved_budget{starved_limits};
  check(validate_spend_proofs(200, staged, chain, tx_prefix, {spent}, {{0, proof}},
                              accept, starved_budget) ==
            validation_result::verification_budget_exceeded,
        "consensus adapter rejects proof exceeding verification budget");

  auto truncated_set = proof_bytes;
  truncated_set.pop_back();
  rejects([&] { (void)parse_proof_set(truncated_set); }, "truncated proof set rejected");
  auto corrupt_magic = proof_bytes;
  corrupt_magic[0] ^= 1;
  rejects([&] { (void)parse_proof_set(corrupt_magic); }, "corrupt proof magic rejected");
  auto zero_count = proof_bytes;
  zero_count[5] = 0; zero_count[6] = 0;
  rejects([&] { (void)parse_proof_set(zero_count); }, "empty encoded proof set rejected");

  // A small, non-normative performance smoke test catches catastrophic
  // regressions without imposing hardware-dependent pass/fail timing limits.
  const auto benchmark_start = std::chrono::steady_clock::now();
  constexpr std::size_t benchmark_iterations = 1000;
  for (std::size_t i = 0; i < benchmark_iterations; ++i)
  {
    const auto encoded = serialize_proof_set({{0, proof}});
    check(parse_proof_set(encoded).size() == 1, "benchmark proof round trip");
  }
  const auto benchmark_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - benchmark_start).count();
  std::cout << "PQ canonical proof benchmark: " << benchmark_iterations
            << " round trips in " << benchmark_ms << " ms\n";

  std::cout << "xgtx post-quantum format checks passed\n";
}
