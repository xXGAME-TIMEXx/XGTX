#include "consensus.h"
#include "hybrid.h"
#include "transparent.h"

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace xgtx_post_quantum;

namespace {

std::uint64_t state = 0x5847545850515354ULL;

std::uint64_t next_random()
{
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

std::vector<std::uint8_t> random_bytes(std::size_t size)
{
  std::vector<std::uint8_t> bytes(size);
  for (auto& byte : bytes) byte = static_cast<std::uint8_t>(next_random());
  return bytes;
}

template <typename Parser>
void exercise(Parser&& parser, const std::vector<std::uint8_t>& bytes,
              const char* name, std::size_t& attempts)
{
  ++attempts;
  try
  {
    parser(bytes);
  }
  catch (const std::invalid_argument&)
  {
    return;
  }
  catch (const std::exception& error)
  {
    std::cerr << "FAIL: " << name << " raised unexpected exception: "
              << error.what() << '\n';
    std::exit(1);
  }
  catch (...)
  {
    std::cerr << "FAIL: " << name << " raised a non-standard exception\n";
    std::exit(1);
  }
}

} // namespace

int main()
{
  std::size_t attempts = 0;
  constexpr std::size_t iterations = 50000;

  for (std::size_t iteration = 0; iteration < iterations; ++iteration)
  {
    const auto size = static_cast<std::size_t>(next_random() % 8193);
    const auto bytes = random_bytes(size);
    exercise([](const auto& value) { (void)parse(value); }, bytes,
             "authorization parser", attempts);
    exercise([](const auto& value) { (void)parse_proof_set(value); }, bytes,
             "proof-set parser", attempts);
    exercise([](const auto& value) { (void)parse_output_commitment(value); }, bytes,
             "output-commitment parser", attempts);
    exercise([](const auto& value) { (void)parse_transparent_address(value); }, bytes,
             "transparent-address parser", attempts);
  }

  // Explicitly exercise the proof-set hard limit without permitting an
  // attacker-controlled allocation inside the parser.
  const auto oversized = random_bytes(512 * 1024 + 1);
  exercise([](const auto& value) { (void)parse_proof_set(value); }, oversized,
           "oversized proof-set parser", attempts);

  std::cout << "PASS: " << attempts
            << " deterministic malformed PQ parser attempts completed\n";
}
