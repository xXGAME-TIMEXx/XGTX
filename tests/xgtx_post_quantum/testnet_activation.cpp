#include "cryptonote_config.h"
#include "hardforks/hardforks.h"

#include <iostream>
#include <stdexcept>

namespace {
void require(const bool condition, const char* message)
{
  if (!condition)
    throw std::runtime_error(message);
}
}

int main()
{
  const auto& testnet_tip = testnet_hard_forks[num_testnet_hard_forks - 1];
  require(testnet_tip.version == HF_VERSION_XGTX_POST_QUANTUM,
          "testnet must advertise HF17");
  require(testnet_tip.height == XGTX_PQ_TESTNET_BETA_ACTIVATION_HEIGHT,
          "testnet HF17 activation height changed unexpectedly");
  require(testnet_tip.time > testnet_hard_forks[num_testnet_hard_forks - 2].time,
          "testnet HF17 timestamp must increase so HardFork loads it");
  require(mainnet_hard_forks[num_mainnet_hard_forks - 1].version !=
              HF_VERSION_XGTX_POST_QUANTUM,
          "mainnet must not activate HF17 in the testnet beta release");
  require(stagenet_hard_forks[num_stagenet_hard_forks - 1].version !=
              HF_VERSION_XGTX_POST_QUANTUM,
          "stagenet must remain unchanged in the testnet beta release");
  std::cout << "PASS: HF17 is testnet-only at height " << testnet_tip.height << '\n';
}
