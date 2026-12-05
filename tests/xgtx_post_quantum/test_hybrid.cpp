#include "hybrid.h"
#include "consensus.h"
#include "openssl_provider.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <cstdlib>
#include <functional>
#include <iostream>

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

void real_provider_round_trip() {
  EVP_PKEY_CTX* generation = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
  check(generation != nullptr, "OpenSSL ML-DSA-65 provider available");
  check(EVP_PKEY_keygen_init(generation) > 0, "ML-DSA keygen initialized");
  EVP_PKEY* key = nullptr;
  check(EVP_PKEY_generate(generation, &key) > 0, "ML-DSA key generated");
  EVP_PKEY_CTX_free(generation);

  auto value = sample(scheme::ml_dsa_65);
  std::size_t public_size = value.public_key.size();
  check(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                        value.public_key.data(), value.public_key.size(),
                                        &public_size) > 0,
        "ML-DSA public key exported");
  check(public_size == value.public_key.size(), "ML-DSA public key size canonical");
  std::array<std::uint8_t, 32> genesis{}; genesis.fill(3);
  std::array<std::uint8_t, 32> prefix{}; prefix.fill(7);
  const auto message = signing_transcript(genesis, prefix, value);

  EVP_MD_CTX* signing = EVP_MD_CTX_new();
  check(signing != nullptr, "ML-DSA signing context allocated");
  check(EVP_DigestSignInit_ex(signing, nullptr, nullptr, nullptr, nullptr, key, nullptr) > 0,
        "ML-DSA signing initialized");
  std::size_t signature_size = value.signature.size();
  check(EVP_DigestSign(signing, value.signature.data(), &signature_size,
                       message.data(), message.size()) > 0,
        "ML-DSA transcript signed");
  check(signature_size == value.signature.size(), "ML-DSA signature size canonical");
  EVP_MD_CTX_free(signing);
  EVP_PKEY_free(key);

  openssl_verifier provider;
  check(provider.supports(scheme::ml_dsa_65), "ML-DSA verifier supported");
  check(verify_hybrid(value, genesis, prefix, provider), "real ML-DSA signature accepted");
  value.signature[0] ^= 1;
  check(!verify_hybrid(value, genesis, prefix, provider), "tampered ML-DSA signature rejected");
  value.signature[0] ^= 1;
  prefix[0] ^= 1;
  check(!verify_hybrid(value, genesis, prefix, provider), "wrong transcript rejected");

  const auto commitment = commit_public_key(value.algorithm, value.public_key);
  check(matches(commitment, value.public_key), "output key commitment matches");
  auto substitute = value.public_key; substitute[0] ^= 1;
  check(!matches(commitment, substitute), "substituted PQ key rejected");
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

  std::cout << "xgtx post-quantum format checks passed\n";
}
