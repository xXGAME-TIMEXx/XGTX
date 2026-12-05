#include "hybrid.h"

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

  std::cout << "xgtx post-quantum format checks passed\n";
}
